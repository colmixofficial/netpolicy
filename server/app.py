"""Exam lock control panel: machines poll this server, the teacher uses the dashboard."""
import csv, hashlib, hmac, io, json, os, posixpath, re, secrets, sqlite3, threading, time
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
KINDS = ("attempt", "tamper", "state", "info")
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


def validate_step(st):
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
    else:
        raise ValueError("unknown step type")
    return out


def validate_steps(steps):
    if not isinstance(steps, list) or not steps or len(steps) > MAX_STEPS:
        bad(f"1 to {MAX_STEPS} steps required")
    out = []
    for i, st in enumerate(steps, 1):
        try:
            out.append(validate_step(st))
        except ValueError as e:
            bad(f"step {i}: {e}")
    if len(json.dumps(out)) > 512 * 1024:
        bad("setup too large")
    return out


# ---- database ----------------------------------------------------------------
_db_lock = threading.RLock()
_conn: Optional[sqlite3.Connection] = None
SCHEMA = """
CREATE TABLE IF NOT EXISTS groups(name TEXT PRIMARY KEY, lock INT NOT NULL DEFAULT 0, strict INT NOT NULL DEFAULT 0,
  allow_hosts TEXT NOT NULL DEFAULT '', notify INT NOT NULL DEFAULT 0, lock_since REAL NOT NULL DEFAULT 0, updated REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS machines(id INTEGER PRIMARY KEY AUTOINCREMENT, hostname TEXT NOT NULL, os TEXT NOT NULL,
  grp TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created REAL, last_seen REAL DEFAULT 0, state TEXT DEFAULT 'off',
  users TEXT DEFAULT '', ip TEXT DEFAULT '', version TEXT DEFAULT '', UNIQUE(hostname, os));
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, machine_id INT NOT NULL, t REAL NOT NULL,
  kind TEXT NOT NULL, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS setups(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, steps TEXT NOT NULL, updated REAL);
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY AUTOINCREMENT, setup_name TEXT NOT NULL, grp TEXT NOT NULL,
  mode TEXT NOT NULL, steps TEXT NOT NULL, created REAL);
CREATE TABLE IF NOT EXISTS job_results(job_id INT NOT NULL, machine_id INT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
  log TEXT NOT NULL DEFAULT '', updated REAL, PRIMARY KEY(job_id, machine_id));
CREATE INDEX IF NOT EXISTS events_machine ON events(machine_id, kind, t);
"""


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
            if "notify" not in [r["name"] for r in _conn.execute("PRAGMA table_info(groups)")]:   # database from before notify existed
                _conn.execute("ALTER TABLE groups ADD COLUMN notify INT NOT NULL DEFAULT 0")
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


def check_allow(value: str) -> str:
    value = " ".join(value.split())
    if not ALLOW_RE.fullmatch(value) or len(value) > 500:
        bad("invalid allow_hosts")
    return value


# ---- sessions + login throttle -------------------------------------------------
def sign(expiry: int) -> str:
    mac = hmac.new(SESSION_SECRET.encode(), str(expiry).encode(), hashlib.sha256).hexdigest()
    return f"{expiry}.{mac}"


def session_ok(cookie: Optional[str]) -> bool:
    try:
        expiry, mac = (cookie or "").split(".")
        return int(expiry) > time.time() and hmac.compare_digest(sign(int(expiry)), f"{expiry}.{mac}")
    except ValueError:
        return False


_fails: dict[str, list[float]] = {}   # ip -> [count, blocked_until]


def teacher(request: Request):
    if not session_ok(request.cookies.get("session")):
        bad("login required", 401)
    # JSON-only writes: together with SameSite=Strict this stops cross-site form posts
    if request.method not in ("GET", "HEAD") and not request.headers.get("content-type", "").startswith("application/json"):
        bad("JSON required", 415)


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


@app.post("/api/agent/enroll")
def enroll(body: Enroll):
    if not hmac.compare_digest(body.key.encode(), ENROLL_KEY.encode()):
        bad("wrong enroll key", 403)
    if not HOST_RE.fullmatch(body.hostname) or body.os not in ("linux", "windows"):
        bad("invalid hostname or os")
    group = check_group(body.group)
    token = secrets.token_urlsafe(32)
    now = time.time()
    with db() as c:
        c.execute("INSERT OR IGNORE INTO groups(name, updated) VALUES(?, ?)", (group, now))
        c.execute("""INSERT INTO machines(hostname, os, grp, token_hash, created) VALUES(?,?,?,?,?)
                     ON CONFLICT(hostname, os) DO UPDATE SET token_hash=excluded.token_hash, grp=excluded.grp, created=excluded.created""",
                  (body.hostname, body.os, group, sha(token), now))
        mid = c.execute("SELECT id FROM machines WHERE hostname=? AND os=?", (body.hostname, body.os)).fetchone()["id"]
    return {"id": mid, "token": token}


class Poll(BaseModel):
    state: str = "off"
    users: Any = ""
    version: str = ""
    events: Any = None
    results: Any = None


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
        m = c.execute("SELECT id, grp, os FROM machines WHERE token_hash=?", (sha(token),)).fetchone() if token else None
        if not m:
            bad("unknown token", 401)
        ip = request.client.host if request.client else ""
        c.execute("UPDATE machines SET last_seen=?, state=?, users=?, ip=?, version=? WHERE id=?",
                  (now, "on" if body.state == "on" else "off", _text(users, 200), ip, _text(body.version, 40), m["id"]))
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
        for r in (body.results if isinstance(body.results, list) else [])[:20]:
            if isinstance(r, dict) and isinstance(r.get("job"), int):
                c.execute("UPDATE job_results SET status=?, log=?, updated=? WHERE job_id=? AND machine_id=? AND status='pending'",
                          ("ok" if r.get("ok") else "failed", _text(r.get("log"), 4000), now, r["job"], m["id"]))
        g = c.execute("SELECT lock, strict, allow_hosts, notify FROM groups WHERE name=?", (m["grp"],)).fetchone()
        jobs = [{"id": j["id"], "mode": j["mode"], "steps": json.loads(j["steps"])} for j in c.execute(
            """SELECT j.id, j.mode, j.steps FROM jobs j JOIN job_results r ON r.job_id=j.id
               WHERE r.machine_id=? AND r.status='pending' AND ?='linux' ORDER BY j.id LIMIT 3""", (m["id"], m["os"]))]
    return {"lock": bool(g and g["lock"]), "strict": bool(g and g["strict"]),
            "allow_hosts": g["allow_hosts"] if g else "", "notify": bool(g and g["notify"]), "poll": 5, "jobs": jobs}


# ---- teacher API -------------------------------------------------------------------
class Login(BaseModel):
    password: str


@app.post("/api/login")
def login(body: Login, request: Request, response: Response):
    ip = request.client.host if request.client else "?"
    count, until = _fails.get(ip, [0, 0.0])
    if until > time.time():
        bad("too many attempts, wait a minute", 429)
    if not hmac.compare_digest(body.password.encode(), ADMIN_PASSWORD.encode()):
        count += 1
        _fails[ip] = [0, time.time() + 60] if count >= 5 else [count, 0.0]
        bad("wrong password", 401)
    _fails.pop(ip, None)
    response.set_cookie("session", sign(int(time.time()) + SESSION_SECS), max_age=SESSION_SECS,
                        httponly=True, secure=True, samesite="strict")
    return {"ok": True}


@app.post("/api/logout")
def logout(response: Response):
    response.delete_cookie("session", httponly=True, secure=True, samesite="strict")
    return {"ok": True}


@app.get("/api/enroll-key", dependencies=[Depends(teacher)])
def enroll_key():
    return {"enroll_key": ENROLL_KEY}


@app.get("/api/overview", dependencies=[Depends(teacher)])
def overview(after: int = 0):
    now = time.time()
    with db() as c:
        groups = [dict(r) for r in c.execute("SELECT * FROM groups ORDER BY name COLLATE NOCASE")]
        counts = {r["machine_id"]: r["n"] for r in c.execute(
            """SELECT e.machine_id, COUNT(*) n FROM events e JOIN machines m ON m.id=e.machine_id
               JOIN groups g ON g.name=m.grp WHERE e.kind='attempt' AND e.t>=g.lock_since GROUP BY e.machine_id""")}
        by_group: dict[str, list] = {g["name"]: [] for g in groups}
        for m in c.execute("SELECT * FROM machines ORDER BY hostname COLLATE NOCASE"):
            by_group.setdefault(m["grp"], []).append({
                "id": m["id"], "hostname": m["hostname"], "os": m["os"], "online": now - (m["last_seen"] or 0) < ONLINE_SECS,
                "state": m["state"], "users": m["users"], "ip": m["ip"], "version": m["version"],
                "last_seen": m["last_seen"], "attempts": counts.get(m["id"], 0)})
        sql = """SELECT e.id, e.t, e.kind, e.text, e.machine_id, m.hostname, m.grp AS grp FROM events e
                 JOIN machines m ON m.id=e.machine_id WHERE e.id>? ORDER BY e.id"""
        rows = c.execute(sql + " LIMIT 200", (after,)).fetchall() if after else \
            c.execute(sql.replace("ORDER BY e.id", "ORDER BY e.id DESC") + " LIMIT 100", (0,)).fetchall()[::-1]
        last = c.execute("SELECT COALESCE(MAX(id),0) n FROM events").fetchone()["n"]
    return {"now": now, "last_id": last, "events": [dict(r) for r in rows],
            "groups": [{**g, "lock": bool(g["lock"]), "strict": bool(g["strict"]), "notify": bool(g["notify"]), "machines": by_group[g["name"]]} for g in groups]}


class GroupIn(BaseModel):
    lock: Optional[bool] = None
    strict: Optional[bool] = None
    notify: Optional[bool] = None
    allow_hosts: Optional[str] = None


@app.post("/api/groups/all", dependencies=[Depends(teacher)])
def groups_all(body: GroupIn):
    if body.lock is None:
        bad("lock required")
    now = time.time()
    with db() as c:
        c.execute("UPDATE groups SET lock_since=CASE WHEN ?=1 AND lock=0 THEN ? ELSE lock_since END, lock=?, updated=?",
                  (int(body.lock), now, int(body.lock), now))
    return {"ok": True}


@app.post("/api/groups/{name}", dependencies=[Depends(teacher)])
def group_set(name: str, body: GroupIn):
    name = check_group(name)
    allow = check_allow(body.allow_hosts) if body.allow_hosts is not None else None
    now = time.time()
    with db() as c:
        c.execute("INSERT OR IGNORE INTO groups(name, updated) VALUES(?, ?)", (name, now))
        if body.lock is not None:
            c.execute("UPDATE groups SET lock_since=CASE WHEN ?=1 THEN ? ELSE lock_since END, lock=? WHERE name=?",
                      (int(body.lock), now, int(body.lock), name))
        if body.strict is not None:
            c.execute("UPDATE groups SET strict=? WHERE name=?", (int(body.strict), name))
        if body.notify is not None:
            c.execute("UPDATE groups SET notify=? WHERE name=?", (int(body.notify), name))
        if allow is not None:
            c.execute("UPDATE groups SET allow_hosts=? WHERE name=?", (allow, name))
        c.execute("UPDATE groups SET updated=? WHERE name=?", (now, name))
    return {"ok": True}


@app.delete("/api/groups/{name}", dependencies=[Depends(teacher)])
def group_delete(name: str):
    with db() as c:
        if c.execute("SELECT 1 FROM machines WHERE grp=?", (name,)).fetchone():
            bad("group is not empty", 409)
        c.execute("DELETE FROM groups WHERE name=?", (name,))
    return {"ok": True}


class MoveIn(BaseModel):
    group: str


@app.post("/api/machines/{mid}", dependencies=[Depends(teacher)])
def machine_move(mid: int, body: MoveIn):
    group = check_group(body.group)
    with db() as c:
        c.execute("INSERT OR IGNORE INTO groups(name, updated) VALUES(?, ?)", (group, time.time()))
        if not c.execute("UPDATE machines SET grp=? WHERE id=?", (group, mid)).rowcount:
            bad("no such machine", 404)
    return {"ok": True}


@app.delete("/api/machines/{mid}", dependencies=[Depends(teacher)])
def machine_delete(mid: int):
    with db() as c:
        c.execute("DELETE FROM events WHERE machine_id=?", (mid,))
        c.execute("DELETE FROM job_results WHERE machine_id=?", (mid,))
        c.execute("DELETE FROM machines WHERE id=?", (mid,))
    return {"ok": True}


@app.get("/api/events.csv", dependencies=[Depends(teacher)])
def events_csv():
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["time", "group", "machine", "kind", "text"])
    with db() as c:
        for r in c.execute("""SELECT e.t, m.grp, m.hostname, e.kind, e.text FROM events e
                              JOIN machines m ON m.id=e.machine_id ORDER BY e.id"""):
            text = r["text"]
            if text[:1] in ("=", "+", "-", "@", "\t", "\r"):   # no spreadsheet formulas
                text = "'" + text
            w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["t"])), r["grp"], r["hostname"], r["kind"], text])
    return PlainTextResponse(out.getvalue(), media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="examlock-log.csv"'})


class ClearIn(BaseModel):
    group: Optional[str] = None


@app.post("/api/events/clear", dependencies=[Depends(teacher)])
def events_clear(body: ClearIn):
    with db() as c:
        if body.group:
            c.execute("DELETE FROM events WHERE machine_id IN (SELECT id FROM machines WHERE grp=?)", (body.group,))
        else:
            c.execute("DELETE FROM events")
    return {"ok": True}


# ---- exam setups (teacher) ---------------------------------------------------------
class SetupIn(BaseModel):
    name: str
    steps: Any


@app.get("/api/setups", dependencies=[Depends(teacher)])
def setups_list():
    with db() as c:
        return [{"id": r["id"], "name": r["name"], "steps": json.loads(r["steps"]), "updated": r["updated"]}
                for r in c.execute("SELECT * FROM setups ORDER BY name COLLATE NOCASE")]


@app.post("/api/setups", dependencies=[Depends(teacher)])
def setup_save(body: SetupIn, id: Optional[int] = None):
    name = body.name.strip()
    if not 1 <= len(name) <= 60:
        bad("name: 1 to 60 characters")
    steps = json.dumps(validate_steps(body.steps))
    with db() as c:
        try:
            if id:
                if not c.execute("UPDATE setups SET name=?, steps=?, updated=? WHERE id=?", (name, steps, time.time(), id)).rowcount:
                    bad("no such setup", 404)
            else:
                id = c.execute("INSERT INTO setups(name, steps, updated) VALUES(?,?,?)", (name, steps, time.time())).lastrowid
        except sqlite3.IntegrityError:
            bad("a setup with this name exists", 409)
    return {"id": id}


@app.post("/api/setups/validate", dependencies=[Depends(teacher)])
def setup_validate(body: SetupIn):
    """Import check: every step error at once ("step N: ..."), with the same rules as save. Saves nothing."""
    steps, errors = body.steps, []
    if not isinstance(steps, list) or not steps or len(steps) > MAX_STEPS:
        errors.append(f"1 to {MAX_STEPS} steps required")
    else:
        for i, st in enumerate(steps, 1):
            try:
                validate_step(st)
            except ValueError as e:
                errors.append(f"step {i}: {e}")
    if not errors:
        try:
            validate_steps(steps)
        except HTTPException as e:
            errors.append(e.detail)
    return {"errors": errors}


@app.delete("/api/setups/{sid}", dependencies=[Depends(teacher)])
def setup_delete(sid: int):
    with db() as c:
        c.execute("DELETE FROM setups WHERE id=?", (sid,))
    return {"ok": True}


class RunIn(BaseModel):
    group: str
    mode: str = "apply"   # apply | reset (removes what the setup creates)


@app.post("/api/setups/{sid}/run", dependencies=[Depends(teacher)])
def setup_run(sid: int, body: RunIn):
    if body.mode not in ("apply", "reset"):
        bad("mode must be apply or reset")
    with db() as c:
        st = c.execute("SELECT name, steps FROM setups WHERE id=?", (sid,)).fetchone()
        if not st:
            bad("no such setup", 404)
        ms = c.execute("SELECT id FROM machines WHERE grp=? AND os='linux'", (body.group,)).fetchall()
        if not ms:
            bad("no Linux machines in this group", 409)
        jid = c.execute("INSERT INTO jobs(setup_name, grp, mode, steps, created) VALUES(?,?,?,?,?)",
                        (st["name"], body.group, body.mode, st["steps"], time.time())).lastrowid
        c.executemany("INSERT INTO job_results(job_id, machine_id) VALUES(?,?)", [(jid, m["id"]) for m in ms])
    return {"job": jid, "machines": len(ms)}


@app.get("/api/jobs", dependencies=[Depends(teacher)])
def jobs_list():
    with db() as c:
        out = []
        for j in c.execute("SELECT id, setup_name, grp, mode, created FROM jobs ORDER BY id DESC LIMIT 15"):
            res = c.execute("""SELECT r.machine_id, m.hostname, r.status, r.log FROM job_results r
                               LEFT JOIN machines m ON m.id=r.machine_id WHERE r.job_id=? ORDER BY m.hostname""", (j["id"],))
            out.append({**dict(j), "results": [dict(r) for r in res]})
    return out
