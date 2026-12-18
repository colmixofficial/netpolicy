"""Exam lock control panel: machines poll this server, the teacher uses the dashboard."""
import csv, hashlib, hmac, io, json, os, posixpath, re, secrets, sqlite3, threading, time, zipfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
ENROLL_KEY = os.environ.get("ENROLL_KEY", "")
SESSION_SECRET = os.environ.get("SESSION_SECRET", "")
DB_PATH = os.environ.get("DB_PATH", "/data/examlock.db")
if len(ADMIN_PASSWORD) < 8 or len(ENROLL_KEY) < 12:
    raise RuntimeError("ADMIN_PASSWORD (min 8 chars) and ENROLL_KEY (min 12 chars) must be set")
if not SESSION_SECRET:   # logins then end at every restart
    SESSION_SECRET = secrets.token_hex(32)

HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,63}$")
GROUP_RE = re.compile(r"^[A-Za-z0-9 _.-]{1,40}$")
ALLOW_RE = re.compile(r"^[A-Za-z0-9. -]*$")   # ends up in a root shell on the clients
ONLINE_SECS = 20
SESSION_SECS = 12 * 3600
# Names the Ubuntu App Center (snap store + apt) needs. Allowed sites match by IP, so downloads that come from
# other CDN names are not covered: check on a real machine and add names to the group's own list if needed.
APPSTORE_HOSTS = ("api.snapcraft.io dashboard.snapcraft.io storage.snapcraftcontent.com "
                  "archive.ubuntu.com security.ubuntu.com changelogs.ubuntu.com")
_purged = 0.0
KINDS = ("attempt", "tamper", "state", "info", "app", "web")
PERSONAL_DAYS = 14   # app and web lines are deleted after this many days
STATIC = Path(__file__).parent / "static"

# ---- exam setup steps ----------------------------------------------------------------
# The agent runs these as root on every Linux VM. Only these fixed step types exist, with strict
# values; the agent checks them again (agent.py in netpolicy.sh keeps the same rules).
STEP_ROOTS = ("/home", "/srv", "/opt", "/mnt", "/media", "/tmp", "/exam", "/data")
PATH_RE = re.compile(r"^/[A-Za-z0-9 _.@+/-]{1,300}$")
NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
MODE_RE = re.compile(r"^[0-7]{3,4}$")
PRIVILEGED_GROUPS = {"root", "sudo", "adm", "admin", "wheel", "shadow", "disk", "docker", "lxd", "staff", "video0"}
MAX_STEPS, MAX_CONTENT = 100, 65536


def _path(v, deleting=False):
    if not isinstance(v, str) or not PATH_RE.fullmatch(v) or posixpath.normpath(v) != v:
        raise ValueError("invalid path")
    root = next((r for r in STEP_ROOTS if v.startswith(r + "/")), None)
    if not root:
        raise ValueError("path must be below " + ", ".join(STEP_ROOTS))
    if deleting and root == "/home" and v.count("/") < 3:
        raise ValueError("delete users with a user step, not their home folder")
    return v


def _name(v):
    if not isinstance(v, str) or not NAME_RE.fullmatch(v):
        raise ValueError("invalid user/group name (lowercase letters, digits, _ -)")
    return v


PKG_RE = re.compile(r"[a-z0-9][a-z0-9+.:-]{0,63}")
PKG_STEPS = ("apt_update", "apt_upgrade", "pkg_install", "pkg_remove")   # root software changes: admin only


def validate_step(st, admin=False):
    if not isinstance(st, dict):
        raise ValueError("step must be an object")
    t = st.get("type")
    out = {"type": t}
    if t in ("dir", "file"):
        out["path"] = _path(st.get("path"))
        out["owner"] = _name(st.get("owner") or "root")
        out["group"] = _name(st.get("group") or out["owner"])
        out["mode"] = st.get("mode") or ("755" if t == "dir" else "644")
        if not isinstance(out["mode"], str) or not MODE_RE.fullmatch(out["mode"]):
            raise ValueError("invalid mode")
        if t == "file":
            c = st.get("content", "")
            if not isinstance(c, str) or len(c) > MAX_CONTENT or "\0" in c:
                raise ValueError("file content too large or binary")
            out["content"] = c
    elif t == "delete":
        out["path"] = _path(st.get("path"), deleting=True)
    elif t in ("group", "group_del"):
        out["name"] = _name(st.get("name"))
        if out["name"] in PRIVILEGED_GROUPS:
            raise ValueError("privileged group")
    elif t == "user":
        out["name"] = _name(st.get("name"))
        pw = st.get("password") or ""
        if not isinstance(pw, str) or len(pw) > 128 or any(c in pw for c in "\n\r\0"):
            raise ValueError("invalid password")
        out["password"] = pw
        groups = st.get("groups") or []
        if not isinstance(groups, list) or len(groups) > 20:
            raise ValueError("groups must be a list")
        out["groups"] = [_name(g) for g in groups]
        if set(out["groups"]) & PRIVILEGED_GROUPS:
            raise ValueError("privileged group (sudo, adm, ...) is not allowed")
    elif t == "user_del":
        out["name"] = _name(st.get("name"))
        out["remove_home"] = bool(st.get("remove_home", True))
    elif t in PKG_STEPS:
        if not admin:
            raise ValueError("only the admin may change software")
        if t in ("pkg_install", "pkg_remove"):
            out["via"] = st.get("via") or "apt"
            pk = st.get("pkgs")
            if out["via"] not in ("apt", "snap") or not isinstance(pk, list) or not 1 <= len(pk) <= 20 \
                    or not all(isinstance(x, str) and PKG_RE.fullmatch(x) for x in pk):
                raise ValueError("via apt or snap, 1 to 20 package names (a-z 0-9 + . : -)")
            out["pkgs"] = pk
    elif t in ("logout", "reboot", "update"):   # no fields: the agent runs them after all other steps
        pass
    else:
        raise ValueError("unknown step type")
    return out


def validate_steps(steps, admin=False):
    if not isinstance(steps, list) or not steps or len(steps) > MAX_STEPS:
        bad(f"1 to {MAX_STEPS} steps required")
    out = []
    for i, st in enumerate(steps, 1):
        try:
            out.append(validate_step(st, admin))
        except ValueError as e:
            bad(f"step {i}: {e}")
    if len(json.dumps(out)) > 512 * 1024:
        bad("setup too large")
    return out


# ---- database ----------------------------------------------------------------
_db_lock = threading.RLock()
_conn: Optional[sqlite3.Connection] = None
SCHEMA = """
CREATE TABLE IF NOT EXISTS teachers(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, pw TEXT NOT NULL,
  enroll_key TEXT NOT NULL, created REAL);
CREATE TABLE IF NOT EXISTS groups(owner INT NOT NULL DEFAULT 0, name TEXT NOT NULL, lock INT NOT NULL DEFAULT 0, strict INT NOT NULL DEFAULT 0,
  allow_hosts TEXT NOT NULL DEFAULT '', notify INT NOT NULL DEFAULT 0, lock_since REAL NOT NULL DEFAULT 0, updated REAL NOT NULL DEFAULT 0,
  appstore INT NOT NULL DEFAULT 0, applog INT NOT NULL DEFAULT 0, weblog INT NOT NULL DEFAULT 0, PRIMARY KEY(owner, name));
CREATE TABLE IF NOT EXISTS machines(id INTEGER PRIMARY KEY AUTOINCREMENT, hostname TEXT NOT NULL, os TEXT NOT NULL,
  grp TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created REAL, last_seen REAL DEFAULT 0, state TEXT DEFAULT 'off',
  users TEXT DEFAULT '', ip TEXT DEFAULT '', version TEXT DEFAULT '', owner INT NOT NULL DEFAULT 0, applied TEXT, label TEXT NOT NULL DEFAULT '', boot TEXT NOT NULL DEFAULT '', agent_name TEXT NOT NULL DEFAULT '', dup INT NOT NULL DEFAULT 0, UNIQUE(hostname, os));
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, machine_id INT NOT NULL, t REAL NOT NULL,
  kind TEXT NOT NULL, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS setups(id INTEGER PRIMARY KEY AUTOINCREMENT, owner INT NOT NULL DEFAULT 0, name TEXT NOT NULL, steps TEXT NOT NULL,
  updated REAL, UNIQUE(owner, name));
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY AUTOINCREMENT, setup_name TEXT NOT NULL, grp TEXT NOT NULL,
  mode TEXT NOT NULL, steps TEXT NOT NULL, created REAL, owner INT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS job_results(job_id INT NOT NULL, machine_id INT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
  log TEXT NOT NULL DEFAULT '', updated REAL, PRIMARY KEY(job_id, machine_id));
CREATE TABLE IF NOT EXISTS inspect(machine_id INT PRIMARY KEY, req INT NOT NULL DEFAULT 0, path TEXT NOT NULL DEFAULT '/',
  done INT NOT NULL DEFAULT 0, result TEXT, t REAL);
CREATE INDEX IF NOT EXISTS events_machine ON events(machine_id, kind, t);
"""


def migrate(c):
    """Old databases: add notify, then owner (0 = admin) to everything; groups and setups are rebuilt for the new keys."""
    cols = lambda t: [r["name"] for r in c.execute(f"PRAGMA table_info({t})")]
    if "notify" not in cols("groups"):
        c.execute("ALTER TABLE groups ADD COLUMN notify INT NOT NULL DEFAULT 0")
    if "weblog" not in cols("groups"):
        c.execute("ALTER TABLE groups ADD COLUMN weblog INT NOT NULL DEFAULT 0")
    if "applog" not in cols("groups"):
        c.execute("ALTER TABLE groups ADD COLUMN applog INT NOT NULL DEFAULT 0")
    if "label" not in cols("machines"):
        c.execute("ALTER TABLE machines ADD COLUMN label TEXT NOT NULL DEFAULT ''")
    if "dup" not in cols("machines"):
        c.execute("ALTER TABLE machines ADD COLUMN dup INT NOT NULL DEFAULT 0")
    if "agent_name" not in cols("machines"):
        c.execute("ALTER TABLE machines ADD COLUMN agent_name TEXT NOT NULL DEFAULT ''")
    if "boot" not in cols("machines"):
        c.execute("ALTER TABLE machines ADD COLUMN boot TEXT NOT NULL DEFAULT ''")
    if "applied" not in cols("machines"):
        c.execute("ALTER TABLE machines ADD COLUMN applied TEXT")
    for t in ("machines", "jobs"):
        if "owner" not in cols(t):
            c.execute(f"ALTER TABLE {t} ADD COLUMN owner INT NOT NULL DEFAULT 0")
    if "owner" not in cols("groups"):
        c.executescript("""BEGIN; ALTER TABLE groups RENAME TO groups_old;
          CREATE TABLE groups(owner INT NOT NULL DEFAULT 0, name TEXT NOT NULL, lock INT NOT NULL DEFAULT 0, strict INT NOT NULL DEFAULT 0,
            allow_hosts TEXT NOT NULL DEFAULT '', notify INT NOT NULL DEFAULT 0, lock_since REAL NOT NULL DEFAULT 0, updated REAL NOT NULL DEFAULT 0,
            PRIMARY KEY(owner, name));
          INSERT INTO groups(name, lock, strict, allow_hosts, notify, lock_since, updated)
            SELECT name, lock, strict, allow_hosts, notify, lock_since, updated FROM groups_old;
          DROP TABLE groups_old; COMMIT;""")
    if "appstore" not in cols("groups"):   # after the rebuild above, which does not carry it
        c.execute("ALTER TABLE groups ADD COLUMN appstore INT NOT NULL DEFAULT 0")
    if "owner" not in cols("setups"):
        c.executescript("""BEGIN; ALTER TABLE setups RENAME TO setups_old;
          CREATE TABLE setups(id INTEGER PRIMARY KEY AUTOINCREMENT, owner INT NOT NULL DEFAULT 0, name TEXT NOT NULL, steps TEXT NOT NULL,
            updated REAL, UNIQUE(owner, name));
          INSERT INTO setups(id, name, steps, updated) SELECT id, name, steps, updated FROM setups_old;
          DROP TABLE setups_old; COMMIT;""")


@contextmanager
def db():
    global _conn
    with _db_lock:
        if _conn is None:
            Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
            _conn = sqlite3.connect(DB_PATH, check_same_thread=False, isolation_level=None)
            _conn.row_factory = sqlite3.Row
            _conn.execute("PRAGMA journal_mode=WAL")
            _conn.executescript(SCHEMA)
            migrate(_conn)
        _conn.execute("BEGIN")
        try:
            yield _conn
            _conn.execute("COMMIT")
        except BaseException:
            _conn.execute("ROLLBACK")
            raise


def sha(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def bad(msg: str, code: int = 400):
    raise HTTPException(code, msg)


def check_group(name: str) -> str:
    name = name.strip()
    if not GROUP_RE.fullmatch(name) or name.lower() == "all" or not name.strip(". "):   # "." and ".." break URLs
        bad("invalid group name")
    return name


def hosts_for(g) -> str:
    """The allowed sites a group really enforces: its own list plus the App Center names when switched on."""
    return " ".join(dict.fromkeys((g["allow_hosts"] + (" " + APPSTORE_HOSTS if g["appstore"] else "")).split()))


def check_allow(value: str) -> str:
    value = " ".join(value.split())
    if not ALLOW_RE.fullmatch(value) or len(value) > 500:
        bad("invalid allow_hosts")
    return value


# ---- sessions + login throttle -------------------------------------------------
def sign(expiry: int, uid: int = 0) -> str:   # uid 0 = admin
    mac = hmac.new(SESSION_SECRET.encode(), f"{expiry}.{uid}".encode(), hashlib.sha256).hexdigest()
    return f"{expiry}.{uid}.{mac}"


def session_uid(cookie: Optional[str]) -> Optional[int]:
    try:
        expiry, uid, mac = (cookie or "").split(".")
        if int(expiry) > time.time() and hmac.compare_digest(sign(int(expiry), int(uid)), f"{expiry}.{uid}.{mac}"):
            return int(uid)
    except ValueError:
        pass
    return None


def hash_pw(password: str) -> str:
    salt = secrets.token_bytes(16)
    return salt.hex() + "$" + hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def check_pw(password: str, stored: str) -> bool:
    salt, _, h = stored.partition("$")
    return hmac.compare_digest(hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex(), h)


_DUMMY_PW = hash_pw("x")   # same work for unknown users, so login time does not tell which names exist
_fails: dict[str, list[float]] = {}   # ip -> [count, blocked_until]


def teacher(request: Request) -> int:
    """Signed-in user id (0 = admin). Everything a teacher can reach is filtered by this id."""
    uid = session_uid(request.cookies.get("session"))
    if uid is None:
        bad("login required", 401)
    if uid:
        with db() as c:
            if not c.execute("SELECT 1 FROM teachers WHERE id=?", (uid,)).fetchone():   # deleted: signed out at once
                bad("login required", 401)
    # JSON-only writes: together with SameSite=Strict this stops cross-site form posts
    if request.method not in ("GET", "HEAD") and not request.headers.get("content-type", "").startswith("application/json"):
        bad("JSON required", 415)
    return uid


def admin(uid: int = Depends(teacher)) -> int:
    if uid:
        bad("admin only", 403)
    return uid


# ---- app -----------------------------------------------------------------------
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/healthz")
def healthz():
    with db() as c:
        c.execute("SELECT 1")
    return {"ok": True}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


# ---- agent API -------------------------------------------------------------------
class Enroll(BaseModel):
    key: str
    hostname: str
    os: str
    group: str = "Default"
    prev: str = ""      # the token this machine used before: tells a reconnect from a clone
    fresh: bool = False  # a template copy enrolling itself: always a new row, never takes over a name


LIVE_SECS = 30    # a machine name seen this recently belongs to a running machine
CLONE_SECS = 12   # two boots polling with one token inside this window: a cloned VM


@app.post("/api/agent/enroll")
def enroll(body: Enroll):
    owner = None   # who the key belongs to: 0 = admin, else a teacher
    if hmac.compare_digest(body.key.encode(), ENROLL_KEY.encode()):
        owner = 0
    else:
        with db() as c:
            for t in c.execute("SELECT id, enroll_key FROM teachers"):
                if hmac.compare_digest(body.key.encode(), t["enroll_key"].encode()):
                    owner = t["id"]
    if owner is None:
        bad("wrong enroll key", 403)
    if not HOST_RE.fullmatch(body.hostname) or body.os not in ("linux", "windows"):
        bad("invalid hostname or os")
    group = check_group(body.group)
    token = secrets.token_urlsafe(32)
    now = time.time()
    with db() as c:
        # A cloned VM brings its template's hostname: a live machine keeps its name, the newcomer becomes name-2, name-3, ...
        for n in range(1, 100):
            name = body.hostname if n == 1 else f"{body.hostname[:58]}-{n}"
            row = c.execute("SELECT id, owner, token_hash, last_seen, created FROM machines WHERE hostname=? AND os=?", (name, body.os)).fetchone()
            if not row:
                break
            if row["owner"] != owner:   # a machine name belongs to one teacher: no taking over another's machine
                bad("this machine name is already used by another account", 409)
            same = bool(body.prev) and hmac.compare_digest(sha(body.prev), row["token_hash"])
            if not body.fresh and (same or now - max(row["last_seen"] or 0, row["created"] or 0) > LIVE_SECS):
                break   # the same machine again, or a name nobody uses any more
        else:
            bad("too many machines with this name", 409)
        c.execute("INSERT OR IGNORE INTO groups(owner, name, updated) VALUES(?, ?, ?)", (owner, group, now))
        c.execute("""INSERT INTO machines(hostname, os, grp, token_hash, created, owner, dup) VALUES(?,?,?,?,?,?,?)
                     ON CONFLICT(hostname, os) DO UPDATE SET token_hash=excluded.token_hash, grp=excluded.grp, created=excluded.created, boot='', dup=excluded.dup""",
                  (name, body.os, group, sha(token), now, owner, int(n > 1)))
        mid = c.execute("SELECT id FROM machines WHERE hostname=? AND os=?", (name, body.os)).fetchone()["id"]
    return {"id": mid, "token": token}


class Poll(BaseModel):
    state: str = "off"
    users: Any = ""
    version: str = ""
    events: Any = None
    results: Any = None
    name: Optional[str] = None   # PC name typed on the machine (sudo netpolicy name); None = old agent
    inspect: Any = None   # answer to an inspector request: {id, path, users, groups, entries, error}
    boot: str = ""        # boot id of the machine: differs between clones that share one token
    applied: Any = None   # {"strict": bool, "hosts": str} the machine really enforces now; absent from old agents


def _text(value: Any, limit: int) -> str:
    return str(value if value is not None else "")[:limit]


@app.post("/api/agent/poll")
def poll(body: Poll, request: Request):
    auth = request.headers.get("authorization", "")
    token = auth[7:] if auth.lower().startswith("bearer ") else ""
    now = time.time()
    users = body.users if isinstance(body.users, str) else " ".join(map(str, body.users or []))
    events = body.events
    if isinstance(events, dict):   # PowerShell 5.1 unwraps one-element arrays
        events = [events]
    if not isinstance(events, list):
        events = []
    with db() as c:
        m = c.execute("SELECT id, hostname, grp, os, owner, boot, last_seen, agent_name FROM machines WHERE token_hash=?", (sha(token),)).fetchone() if token else None
        if not m:
            bad("unknown token", 401)
        boot = _text(body.boot, 64)
        if boot and m["boot"] and boot != m["boot"] and now - (m["last_seen"] or 0) < CLONE_SECS:
            # Another boot uses this token right now: a cloned VM. It gets its own row (name-2, name-3 ...) and token, marked as clone.
            for n in range(2, 100):
                name = f"{m['hostname'][:58]}-{n}"
                if not c.execute("SELECT 1 FROM machines WHERE hostname=? AND os=?", (name, m["os"])).fetchone():
                    break
            new = secrets.token_urlsafe(32)
            c.execute("INSERT INTO machines(hostname, os, grp, token_hash, created, owner, boot, dup) VALUES(?,?,?,?,?,?,?,1)",
                      (name, m["os"], m["grp"], sha(new), now, m["owner"], boot))
            return {"token": new, "lock": False, "strict": False, "allow_hosts": "", "notify": False, "applog": False, "weblog": False, "poll": 2, "jobs": []}
        ip = request.client.host if request.client else ""
        ap = body.applied
        ap = json.dumps([bool(ap.get("strict")), " ".join(_text(ap.get("hosts"), 500).split())]) if isinstance(ap, dict) else None
        c.execute("UPDATE machines SET last_seen=?, state=?, users=?, ip=?, version=?, applied=?, boot=? WHERE id=?",
                  (now, "on" if body.state == "on" else "off", _text(users, 200), ip, _text(body.version, 40), ap, boot or m["boot"], m["id"]))
        name = body.name if isinstance(body.name, str) and LABEL_RE.fullmatch(body.name.strip()) else None
        if name is not None and name.strip() != m["agent_name"]:   # a new local name wins once; the panel can rename again later
            c.execute("UPDATE machines SET agent_name=?, label=? WHERE id=?", (name.strip(), name.strip(), m["id"]))
        global _purged
        if now - _purged > 3600:   # data protection: browsing and app lines do not stay
            _purged = now
            c.execute("DELETE FROM events WHERE kind IN ('app','web') AND t<?", (now - PERSONAL_DAYS * 86400,))
        for e in events[:500]:
            if not isinstance(e, dict):
                continue
            try:
                t = float(e.get("t"))
            except (TypeError, ValueError):
                t = now
            if abs(t - now) > 86400:
                t = now
            kind = e.get("kind") if e.get("kind") in KINDS else "info"
            c.execute("INSERT INTO events(machine_id, t, kind, text) VALUES(?,?,?,?)", (m["id"], t, kind, _text(e.get("text"), 300)))
        ins = body.inspect if isinstance(body.inspect, dict) else None
        if ins and isinstance(ins.get("id"), int):
            c.execute("UPDATE inspect SET result=?, done=?, t=? WHERE machine_id=? AND req=?",
                      (json.dumps(clean_inspect(ins)), ins["id"], now, m["id"], ins["id"]))
        for r in (body.results if isinstance(body.results, list) else [])[:20]:
            if isinstance(r, dict) and isinstance(r.get("job"), int):
                c.execute("UPDATE job_results SET status=?, log=?, updated=? WHERE job_id=? AND machine_id=? AND status='pending'",
                          ("ok" if r.get("ok") else "failed", _text(r.get("log"), 4000), now, r["job"], m["id"]))
        g = c.execute("SELECT lock, strict, allow_hosts, notify, appstore, applog, weblog FROM groups WHERE name=? AND owner=?", (m["grp"], m["owner"])).fetchone()
        jobs = [{"id": j["id"], "mode": j["mode"], "steps": json.loads(j["steps"])} for j in c.execute(
            """SELECT j.id, j.mode, j.steps FROM jobs j JOIN job_results r ON r.job_id=j.id
               WHERE r.machine_id=? AND r.status='pending' AND ?='linux' ORDER BY j.id LIMIT 3""", (m["id"], m["os"]))]
        want = c.execute("SELECT req, path FROM inspect WHERE machine_id=? AND req>done", (m["id"],)).fetchone()
    return {"lock": bool(g and g["lock"]), "strict": bool(g and g["strict"]),
            "inspect": {"id": want["req"], "path": want["path"]} if want else None,
            "allow_hosts": hosts_for(g) if g else "", "notify": bool(g and g["notify"]), "applog": bool(g and g["applog"]), "weblog": bool(g and g["weblog"]), "poll": 5, "jobs": jobs}


# ---- teacher API -------------------------------------------------------------------
class Login(BaseModel):
    password: str
    user: str = ""   # empty or "admin": the admin password; else a teacher name


@app.post("/api/login")
def login(body: Login, request: Request, response: Response):
    ip = request.client.host if request.client else "?"
    count, until = _fails.get(ip, [0, 0.0])
    if until > time.time():
        bad("too many attempts, wait a minute", 429)
    user, uid = body.user.strip().lower(), None
    if user in ("", "admin"):
        if hmac.compare_digest(body.password.encode(), ADMIN_PASSWORD.encode()):
            uid = 0
    else:
        with db() as c:
            t = c.execute("SELECT id, pw FROM teachers WHERE name=?", (user,)).fetchone()
        if check_pw(body.password, t["pw"] if t else _DUMMY_PW) and t:
            uid = t["id"]
    if uid is None:
        count += 1
        _fails[ip] = [0, time.time() + 60] if count >= 5 else [count, 0.0]
        bad("wrong name or password", 401)
    _fails.pop(ip, None)
    response.set_cookie("session", sign(int(time.time()) + SESSION_SECS, uid), max_age=SESSION_SECS,
                        httponly=True, secure=True, samesite="strict")
    return {"ok": True}


@app.post("/api/logout")
def logout(response: Response):
    response.delete_cookie("session", httponly=True, secure=True, samesite="strict")
    return {"ok": True}


@app.get("/api/me")
def me(uid: int = Depends(teacher)):
    if not uid:
        return {"name": "admin", "admin": True}
    with db() as c:
        return {"name": c.execute("SELECT name FROM teachers WHERE id=?", (uid,)).fetchone()["name"], "admin": False}


@app.get("/api/enroll-key")
def enroll_key(uid: int = Depends(teacher)):
    if not uid:
        return {"enroll_key": ENROLL_KEY}
    with db() as c:
        return {"enroll_key": c.execute("SELECT enroll_key FROM teachers WHERE id=?", (uid,)).fetchone()["enroll_key"]}


# ---- Windows download (cmd with server, key and group filled in) ----------------------
WINDOWS_DIR = Path(os.environ.get("WINDOWS_DIR", "/app/windows"))   # mounted from the repo checkout


def windows_cmd(request: Request, uid: int, group: str) -> bytes:
    group = check_group(group)
    key = enroll_key(uid)["enroll_key"]
    text = (WINDOWS_DIR / "Start-ExamLock.cmd").read_bytes().decode()
    server = str(request.base_url).rstrip("/")
    for name, val in (("SERVER", server), ("KEY", key), ("GROUP", group)):
        text, n = re.subn(rf"(?m)^set {name}=[^\r\n]*", lambda _m, name=name, val=val: f"set {name}={val}", text, count=1)
        if n != 1:
            bad("Start-ExamLock.cmd on the panel has no 'set %s=' line" % name, 500)
    return text.encode()


@app.get("/api/Start-ExamLock.cmd")
def windows_cmd_download(request: Request, group: str = "Default", uid: int = Depends(teacher)):
    """Only the cmd file: it needs ExamLock.ps1 and the page folder next to it (see windows.zip)."""
    return Response(windows_cmd(request, uid, group), media_type="text/plain",
                    headers={"Content-Disposition": 'attachment; filename="Start-ExamLock.cmd"', "Cache-Control": "no-store"})


@app.get("/api/ExamLock-windows.zip")
def windows_zip(request: Request, group: str = "Default", uid: int = Depends(teacher)):
    """Everything a Windows PC needs, with server, key and group already in Start-ExamLock.cmd."""
    cmd = windows_cmd(request, uid, group)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("ExamLock/Start-ExamLock.cmd", cmd)
        for rel in ("ExamLock.ps1", "Stop-ExamLock.cmd", "page/index.html"):
            z.writestr("ExamLock/" + rel, (WINDOWS_DIR / rel).read_bytes())
    return Response(buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="ExamLock-windows.zip"', "Cache-Control": "no-store"})


# ---- accounts (admin only) --------------------------------------------------------
TEACHER_RE = re.compile(r"[a-z0-9_.-]{2,32}")


def check_password(p: str) -> str:
    if not isinstance(p, str) or not 8 <= len(p) <= 200:
        bad("password: 8 to 200 characters")
    return p


class TeacherIn(BaseModel):
    name: str
    password: str


class PasswordIn(BaseModel):
    password: str


@app.get("/api/teachers", dependencies=[Depends(admin)])
def teachers_list():
    with db() as c:
        return [{"id": t["id"], "name": t["name"], "created": t["created"], "machines": t["n"]} for t in c.execute(
            """SELECT t.id, t.name, t.created, (SELECT COUNT(*) FROM machines m WHERE m.owner=t.id) n
               FROM teachers t ORDER BY t.name""")]


@app.post("/api/teachers", dependencies=[Depends(admin)])
def teacher_add(body: TeacherIn):
    name = body.name.strip().lower()
    if not TEACHER_RE.fullmatch(name) or name == "admin":
        bad("name: 2 to 32 of a-z 0-9 _ . -  (not \"admin\")")
    pw = hash_pw(check_password(body.password))
    with db() as c:
        try:
            tid = c.execute("INSERT INTO teachers(name, pw, enroll_key, created) VALUES(?,?,?,?)",
                            (name, pw, secrets.token_urlsafe(18), time.time())).lastrowid
        except sqlite3.IntegrityError:
            bad("this name exists", 409)
    return {"id": tid}


@app.post("/api/teachers/{tid}/password", dependencies=[Depends(admin)])
def teacher_password(tid: int, body: PasswordIn):
    with db() as c:
        if not c.execute("UPDATE teachers SET pw=? WHERE id=?", (hash_pw(check_password(body.password)), tid)).rowcount:
            bad("no such teacher", 404)
    return {"ok": True}


@app.delete("/api/teachers/{tid}", dependencies=[Depends(admin)])
def teacher_delete(tid: int):
    """Removes the account and everything it owns. Their machines keep running their last state but no longer report."""
    with db() as c:
        c.execute("DELETE FROM events WHERE machine_id IN (SELECT id FROM machines WHERE owner=?)", (tid,))
        c.execute("DELETE FROM job_results WHERE machine_id IN (SELECT id FROM machines WHERE owner=?)", (tid,))
        c.execute("DELETE FROM job_results WHERE job_id IN (SELECT id FROM jobs WHERE owner=?)", (tid,))
        for t in ("machines", "jobs", "groups", "setups"):
            c.execute(f"DELETE FROM {t} WHERE owner=?", (tid,))
        c.execute("DELETE FROM teachers WHERE id=?", (tid,))
    return {"ok": True}


# ---- teacher API: every query below is filtered by the signed-in owner ------------
@app.get("/api/overview")
def overview(after: int = 0, uid: int = Depends(teacher)):
    now = time.time()
    with db() as c:
        groups = [dict(r) for r in c.execute("SELECT * FROM groups WHERE owner=? ORDER BY name COLLATE NOCASE", (uid,))]
        counts = {r["machine_id"]: r["n"] for r in c.execute(
            """SELECT e.machine_id, COUNT(*) n FROM events e JOIN machines m ON m.id=e.machine_id
               JOIN groups g ON g.name=m.grp AND g.owner=m.owner
               WHERE m.owner=? AND e.kind='attempt' AND e.t>=g.lock_since GROUP BY e.machine_id""", (uid,))}
        tampered = {r["machine_id"] for r in c.execute(
            """SELECT DISTINCT e.machine_id FROM events e JOIN machines m ON m.id=e.machine_id
               JOIN groups g ON g.name=m.grp AND g.owner=m.owner
               WHERE m.owner=? AND e.kind='tamper' AND e.t>=g.lock_since""", (uid,))}
        by_group: dict[str, list] = {g["name"]: [] for g in groups}
        gmap = {g["name"]: g for g in groups}
        for m in c.execute("SELECT * FROM machines WHERE owner=? ORDER BY hostname COLLATE NOCASE", (uid,)):
            g = gmap.get(m["grp"])
            online = now - (m["last_seen"] or 0) < ONLINE_SECS
            if not online or not g:
                sync = "offline"
            elif m["os"] != "linux":
                sync = "n/a"        # the Windows script has no allowed sites or strict mode
            elif m["applied"] is None:
                sync = "unknown"    # old agent: cannot report what it enforces
            else:
                want = [bool(g["strict"]), hosts_for(g)] if g["lock"] else None
                have = json.loads(m["applied"]) if m["state"] == "on" else None
                sync = "ok" if want == have else "pending"
            by_group.setdefault(m["grp"], []).append({
                "id": m["id"], "hostname": m["hostname"], "label": m["label"], "os": m["os"], "online": now - (m["last_seen"] or 0) < ONLINE_SECS,
                "state": m["state"], "users": m["users"], "ip": m["ip"], "version": m["version"],
                "last_seen": m["last_seen"], "attempts": counts.get(m["id"], 0), "tamper": m["id"] in tampered, "sync": sync, "clone": bool(m["dup"])})
        sql = """SELECT e.id, e.t, e.kind, e.text, e.machine_id, m.hostname, m.grp AS grp FROM events e
                 JOIN machines m ON m.id=e.machine_id WHERE m.owner=? AND e.id>? ORDER BY e.id"""
        rows = c.execute(sql + " LIMIT 200", (uid, after)).fetchall() if after else \
            c.execute(sql.replace("ORDER BY e.id", "AND e.kind!='app' ORDER BY e.id DESC") + " LIMIT 100", (uid, 0)).fetchall()[::-1]   # first load: app lines must not push attempts out
        last = c.execute("SELECT COALESCE(MAX(e.id),0) n FROM events e JOIN machines m ON m.id=e.machine_id WHERE m.owner=?", (uid,)).fetchone()["n"]
    return {"now": now, "last_id": last, "agent_version": agent_version(), "events": [dict(r) for r in rows],
            "groups": [{**g, "lock": bool(g["lock"]), "strict": bool(g["strict"]), "notify": bool(g["notify"]), "appstore": bool(g["appstore"]), "applog": bool(g["applog"]), "weblog": bool(g["weblog"]), "machines": by_group[g["name"]]} for g in groups]}


class GroupIn(BaseModel):
    lock: Optional[bool] = None
    strict: Optional[bool] = None
    notify: Optional[bool] = None
    appstore: Optional[bool] = None
    applog: Optional[bool] = None
    weblog: Optional[bool] = None
    allow_hosts: Optional[str] = None


@app.post("/api/groups/all")
def groups_all(body: GroupIn, uid: int = Depends(teacher)):
    if body.lock is None:
        bad("lock required")
    now = time.time()
    with db() as c:
        c.execute("UPDATE groups SET lock_since=CASE WHEN ?=1 AND lock=0 THEN ? ELSE lock_since END, lock=?, updated=? WHERE owner=?",
                  (int(body.lock), now, int(body.lock), now, uid))
    return {"ok": True}


@app.post("/api/groups/{name}")
def group_set(name: str, body: GroupIn, uid: int = Depends(teacher)):
    name = check_group(name)
    allow = check_allow(body.allow_hosts) if body.allow_hosts is not None else None
    now = time.time()
    with db() as c:
        c.execute("INSERT OR IGNORE INTO groups(owner, name, updated) VALUES(?, ?, ?)", (uid, name, now))
        if body.lock is not None:
            c.execute("UPDATE groups SET lock_since=CASE WHEN ?=1 THEN ? ELSE lock_since END, lock=? WHERE name=? AND owner=?",
                      (int(body.lock), now, int(body.lock), name, uid))
        if body.strict is not None:
            c.execute("UPDATE groups SET strict=? WHERE name=? AND owner=?", (int(body.strict), name, uid))
        if body.appstore is not None:
            c.execute("UPDATE groups SET appstore=? WHERE name=? AND owner=?", (int(body.appstore), name, uid))
        if body.applog is not None:
            c.execute("UPDATE groups SET applog=? WHERE name=? AND owner=?", (int(body.applog), name, uid))
        if body.weblog is not None:
            c.execute("UPDATE groups SET weblog=? WHERE name=? AND owner=?", (int(body.weblog), name, uid))
        if body.notify is not None:
            c.execute("UPDATE groups SET notify=? WHERE name=? AND owner=?", (int(body.notify), name, uid))
        if allow is not None:
            c.execute("UPDATE groups SET allow_hosts=? WHERE name=? AND owner=?", (allow, name, uid))
        c.execute("UPDATE groups SET updated=? WHERE name=? AND owner=?", (now, name, uid))
    return {"ok": True}


@app.delete("/api/groups/{name}")
def group_delete(name: str, uid: int = Depends(teacher)):
    with db() as c:
        if c.execute("SELECT 1 FROM machines WHERE grp=? AND owner=?", (name, uid)).fetchone():
            bad("group is not empty", 409)
        c.execute("DELETE FROM groups WHERE name=? AND owner=?", (name, uid))
    return {"ok": True}


LABEL_RE = re.compile(r"[^\x00-\x1f<>]{0,40}")


class MoveIn(BaseModel):
    group: Optional[str] = None   # move to this group
    label: Optional[str] = None   # short display name, empty = none


@app.post("/api/machines/{mid}")
def machine_move(mid: int, body: MoveIn, uid: int = Depends(teacher)):
    group = check_group(body.group) if body.group is not None else None
    label = body.label.strip() if body.label is not None else None
    if label is not None and not LABEL_RE.fullmatch(label):
        bad("name: up to 40 characters, no < or >")
    with db() as c:
        if not c.execute("SELECT 1 FROM machines WHERE id=? AND owner=?", (mid, uid)).fetchone():
            bad("no such machine", 404)
        if group is not None:
            c.execute("INSERT OR IGNORE INTO groups(owner, name, updated) VALUES(?, ?, ?)", (uid, group, time.time()))
            c.execute("UPDATE machines SET grp=? WHERE id=? AND owner=?", (group, mid, uid))
        if label is not None:
            c.execute("UPDATE machines SET label=? WHERE id=? AND owner=?", (label, mid, uid))
    return {"ok": True}


@app.delete("/api/machines/{mid}")
def machine_delete(mid: int, uid: int = Depends(teacher)):
    with db() as c:
        if c.execute("SELECT 1 FROM machines WHERE id=? AND owner=?", (mid, uid)).fetchone():
            c.execute("DELETE FROM events WHERE machine_id=?", (mid,))
            c.execute("DELETE FROM job_results WHERE machine_id=?", (mid,))
            c.execute("DELETE FROM machines WHERE id=?", (mid,))
    return {"ok": True}


def _s(v, n=80):
    return str(v if v is not None else "")[:n]


def clean_inspect(r):
    """What a machine reports about itself: only plain, bounded values reach the database."""
    def rows(key, cap, fn):
        v = r.get(key)
        return [fn(x) for x in v[:cap] if isinstance(x, dict)] if isinstance(v, list) else []
    return {"path": _s(r.get("path"), 300), "error": _s(r.get("error"), 200),
            "users": rows("users", 200, lambda x: {"name": _s(x.get("name"), 40), "uid": int(x.get("uid") or 0), "home": _s(x.get("home"), 100),
                                                   "groups": [_s(g, 40) for g in (x.get("groups") or [])[:30]]}),
            "groups": rows("groups", 200, lambda x: {"name": _s(x.get("name"), 40), "gid": int(x.get("gid") or 0),
                                                     "members": [_s(g, 40) for g in (x.get("members") or [])[:60]]}),
            "entries": rows("entries", 300, lambda x: {"name": _s(x.get("name"), 120), "type": x.get("type") if x.get("type") in ("dir", "file", "link") else "file",
                                                       "owner": _s(x.get("owner"), 40), "group": _s(x.get("group"), 40), "mode": _s(x.get("mode"), 4),
                                                       "size": int(x.get("size") or 0)})}


class InspectIn(BaseModel):
    path: str = "/"


def _linux_machine(c, mid, uid):
    m = c.execute("SELECT id, hostname, os, grp FROM machines WHERE id=? AND owner=?", (mid, uid)).fetchone()
    if not m:
        bad("no such machine", 404)
    if m["os"] != "linux":
        bad("only Linux machines can be inspected", 409)
    return m


@app.post("/api/machines/{mid}/inspect")
def inspect_ask(mid: int, body: InspectIn, uid: int = Depends(teacher)):
    """Ask the machine for its users, groups and the content of one folder (read only; it answers on its next poll)."""
    path = body.path.rstrip("/") or "/"
    if path != "/" and path not in STEP_ROOTS:
        try:
            path = _path(path)
        except ValueError as e:
            bad(str(e))
    with db() as c:
        _linux_machine(c, mid, uid)
        c.execute("""INSERT INTO inspect(machine_id, req, path, done) VALUES(?,1,?,0)
                     ON CONFLICT(machine_id) DO UPDATE SET req=req+1, path=excluded.path""", (mid, path))
        req = c.execute("SELECT req FROM inspect WHERE machine_id=?", (mid,)).fetchone()["req"]
    return {"req": req}


@app.get("/api/machines/{mid}/inspect")
def inspect_get(mid: int, uid: int = Depends(teacher)):
    with db() as c:
        _linux_machine(c, mid, uid)
        r = c.execute("SELECT req, path, done, result, t FROM inspect WHERE machine_id=?", (mid,)).fetchone()
    if not r:
        return {"req": 0, "done": 0, "result": None}
    return {"req": r["req"], "done": r["done"], "path": r["path"], "t": r["t"], "result": json.loads(r["result"]) if r["result"] else None}


class StepsIn(BaseModel):
    steps: list


@app.post("/api/machines/{mid}/steps")
def machine_steps(mid: int, body: StepsIn, uid: int = Depends(teacher)):
    """Run fixed steps (folder, user, group, delete ...) on this one machine."""
    steps = validate_steps(body.steps, uid == 0)
    with db() as c:
        m = _linux_machine(c, mid, uid)
        jid = c.execute("INSERT INTO jobs(setup_name, grp, mode, steps, created, owner) VALUES(?,?,?,?,?,?)",
                        ("Manual: " + m["hostname"], m["grp"], "apply", json.dumps(steps), time.time(), uid)).lastrowid
        c.execute("INSERT INTO job_results(job_id, machine_id) VALUES(?,?)", (jid, mid))
    return {"job": jid}


@app.get("/api/machines/{mid}/events")
def machine_events(mid: int, uid: int = Depends(teacher)):
    """The last 300 events of one machine, newest last."""
    with db() as c:
        if not c.execute("SELECT 1 FROM machines WHERE id=? AND owner=?", (mid, uid)).fetchone():
            bad("no such machine", 404)
        rows = c.execute("SELECT id, t, kind, text FROM events WHERE machine_id=? ORDER BY id DESC LIMIT 300", (mid,)).fetchall()
    return [dict(r) for r in rows[::-1]]


@app.get("/api/events.csv")
def events_csv(uid: int = Depends(teacher)):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["time", "group", "machine", "kind", "text"])
    with db() as c:
        for r in c.execute("""SELECT e.t, m.grp, m.hostname, e.kind, e.text FROM events e
                              JOIN machines m ON m.id=e.machine_id WHERE m.owner=? ORDER BY e.id""", (uid,)):
            text = r["text"]
            if text[:1] in ("=", "+", "-", "@", "\t", "\r"):   # no spreadsheet formulas
                text = "'" + text
            w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["t"])), r["grp"], r["hostname"], r["kind"], text])
    return PlainTextResponse(out.getvalue(), media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="examlock-log.csv"'})


class ClearIn(BaseModel):
    group: Optional[str] = None


@app.post("/api/events/clear")
def events_clear(body: ClearIn, uid: int = Depends(teacher)):
    with db() as c:
        if body.group:
            c.execute("DELETE FROM events WHERE machine_id IN (SELECT id FROM machines WHERE grp=? AND owner=?)", (body.group, uid))
        else:
            c.execute("DELETE FROM events WHERE machine_id IN (SELECT id FROM machines WHERE owner=?)", (uid,))
    return {"ok": True}


# ---- exam setups (teacher) ---------------------------------------------------------
class SetupIn(BaseModel):
    name: str
    steps: Any


@app.get("/api/setups")
def setups_list(uid: int = Depends(teacher)):
    with db() as c:
        return [{"id": r["id"], "name": r["name"], "steps": json.loads(r["steps"]), "updated": r["updated"]}
                for r in c.execute("SELECT * FROM setups WHERE owner=? ORDER BY name COLLATE NOCASE", (uid,))]


@app.post("/api/setups")
def setup_save(body: SetupIn, id: Optional[int] = None, uid: int = Depends(teacher)):
    name = body.name.strip()
    if not 1 <= len(name) <= 60:
        bad("name: 1 to 60 characters")
    steps = json.dumps(validate_steps(body.steps, uid == 0))
    with db() as c:
        try:
            if id:
                if not c.execute("UPDATE setups SET name=?, steps=?, updated=? WHERE id=? AND owner=?", (name, steps, time.time(), id, uid)).rowcount:
                    bad("no such setup", 404)
            else:
                id = c.execute("INSERT INTO setups(owner, name, steps, updated) VALUES(?,?,?,?)", (uid, name, steps, time.time())).lastrowid
        except sqlite3.IntegrityError:
            bad("a setup with this name exists", 409)
    return {"id": id}


@app.post("/api/setups/validate")
def setup_validate(body: SetupIn, uid: int = Depends(teacher)):
    """Import check: every step error at once ("step N: ..."), with the same rules as save. Saves nothing."""
    steps, errors = body.steps, []
    if not isinstance(steps, list) or not steps or len(steps) > MAX_STEPS:
        errors.append(f"1 to {MAX_STEPS} steps required")
    else:
        for i, st in enumerate(steps, 1):
            try:
                validate_step(st, uid == 0)
            except ValueError as e:
                errors.append(f"step {i}: {e}")
    if not errors:
        try:
            validate_steps(steps, uid == 0)
        except HTTPException as e:
            errors.append(e.detail)
    return {"errors": errors}


@app.delete("/api/setups/{sid}")
def setup_delete(sid: int, uid: int = Depends(teacher)):
    with db() as c:
        c.execute("DELETE FROM setups WHERE id=? AND owner=?", (sid, uid))
    return {"ok": True}


class RunIn(BaseModel):
    group: str
    mode: str = "apply"   # apply | reset (removes what the setup creates)


@app.post("/api/setups/{sid}/run")
def setup_run(sid: int, body: RunIn, uid: int = Depends(teacher)):
    if body.mode not in ("apply", "reset"):
        bad("mode must be apply or reset")
    with db() as c:
        st = c.execute("SELECT name, steps FROM setups WHERE id=? AND owner=?", (sid, uid)).fetchone()
        if not st:
            bad("no such setup", 404)
        ms = c.execute("SELECT id FROM machines WHERE grp=? AND os='linux' AND owner=?", (body.group, uid)).fetchall()
        if not ms:
            bad("no Linux machines in this group", 409)
        jid = c.execute("INSERT INTO jobs(setup_name, grp, mode, steps, created, owner) VALUES(?,?,?,?,?,?)",
                        (st["name"], body.group, body.mode, st["steps"], time.time(), uid)).lastrowid
        c.executemany("INSERT INTO job_results(job_id, machine_id) VALUES(?,?)", [(jid, m["id"]) for m in ms])
    return {"job": jid, "machines": len(ms)}


AGENT_SCRIPT = Path(os.environ.get("AGENT_SCRIPT", "/app/netpolicy.sh"))   # mounted from the repo checkout


def agent_version() -> str:
    try:
        m = re.search(rb"^VERSION=([0-9.]+)", AGENT_SCRIPT.read_bytes(), re.M)
        return m.group(1).decode() if m else ""
    except OSError:
        return ""


@app.get("/api/agent/script")
def agent_script(request: Request):
    auth = request.headers.get("authorization", "")
    token = auth[7:] if auth.lower().startswith("bearer ") else ""
    with db() as c:
        if not token or not c.execute("SELECT 1 FROM machines WHERE token_hash=?", (sha(token),)).fetchone():
            bad("unknown token", 401)
    if not agent_version():
        bad("no agent script on this panel", 404)
    return Response(AGENT_SCRIPT.read_bytes(), media_type="text/plain")


@app.post("/api/groups/{name}/update")
def group_update(name: str, uid: int = Depends(teacher)):
    """Ask every Linux machine of the group to install the agent version this panel serves."""
    name = check_group(name)
    with db() as c:
        ms = c.execute("SELECT id FROM machines WHERE grp=? AND os='linux' AND owner=?", (name, uid)).fetchall()
        if not ms:
            bad("no Linux machines in this group", 409)
        jid = c.execute("INSERT INTO jobs(setup_name, grp, mode, steps, created, owner) VALUES(?,?,?,?,?,?)",
                        ("Update agents", name, "apply", json.dumps([{"type": "update"}]), time.time(), uid)).lastrowid
        c.executemany("INSERT INTO job_results(job_id, machine_id) VALUES(?,?)", [(jid, m["id"]) for m in ms])
    return {"job": jid, "machines": len(ms), "version": agent_version()}


@app.get("/api/jobs")
def jobs_list(uid: int = Depends(teacher)):
    with db() as c:
        out = []
        for j in c.execute("SELECT id, setup_name, grp, mode, created FROM jobs WHERE owner=? ORDER BY id DESC LIMIT 15", (uid,)):
            res = c.execute("""SELECT r.machine_id, m.hostname, r.status, r.log FROM job_results r
                               LEFT JOIN machines m ON m.id=r.machine_id WHERE r.job_id=? ORDER BY m.hostname""", (j["id"],))
            out.append({**dict(j), "results": [dict(r) for r in res]})
    return out
