"""Teacher accounts: each teacher sees and changes only their own rooms."""
import os, sqlite3, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
os.environ.setdefault("ADMIN_PASSWORD", "teacher-pass")
os.environ.setdefault("ENROLL_KEY", "enroll-key-123456")
os.environ.setdefault("SESSION_SECRET", "s" * 32)
os.environ.setdefault("DB_PATH", os.path.join(os.environ.get("TMPDIR", "/tmp"), f"examlock-test-{os.getpid()}.db"))
import time
import pytest
from fastapi.testclient import TestClient
import app as panel

J = {"content-type": "application/json"}
STEPS = [{"type": "dir", "path": "/exam/x"}]


@pytest.fixture()
def world():
    with panel.db() as d:
        for t in ("events", "machines", "groups", "setups", "jobs", "job_results", "teachers"):
            d.execute(f"DELETE FROM {t}")
    panel._fails.clear()
    mk = lambda: TestClient(panel.app, base_url="https://testserver")
    admin, ann, bob = mk(), mk(), mk()
    assert admin.post("/api/login", json={"password": "teacher-pass"}).status_code == 200
    keys = {}
    for name, cl in (("ann", ann), ("bob", bob)):
        assert admin.post("/api/teachers", json={"name": name, "password": name + "-password"}, headers=J).status_code == 200
        assert cl.post("/api/login", json={"user": name, "password": name + "-password"}).status_code == 200
        keys[name] = cl.get("/api/enroll-key").json()["enroll_key"]
    return admin, ann, bob, keys


def enroll(cl, key, host, group="313", os_="linux"):
    r = cl.post("/api/agent/enroll", json={"key": key, "hostname": host, "os": os_, "group": group})
    return r


def test_rooms_are_separate(world):
    admin, ann, bob, keys = world
    ta = enroll(ann, keys["ann"], "a1").json()["token"]
    enroll(bob, keys["bob"], "b1")
    enroll(admin, "enroll-key-123456", "m1")
    for cl, host in ((ann, "a1"), (bob, "b1"), (admin, "m1")):   # same group name "313" for everyone
        o = cl.get("/api/overview").json()
        assert [m["hostname"] for g in o["groups"] for m in g["machines"]] == [host]
    # ann locks her 313: bob's and the admin's 313 stay open, her machine gets the lock
    ann.post("/api/groups/313", json={"lock": True}, headers=J)
    assert bob.get("/api/overview").json()["groups"][0]["lock"] is False
    assert admin.get("/api/overview").json()["groups"][0]["lock"] is False
    r = ann.post("/api/agent/poll", json={}, headers={"authorization": "Bearer " + ta, **J})
    assert r.json()["lock"] is True
    # "all off / all on" only touches the caller's groups
    bob.post("/api/groups/all", json={"lock": True}, headers=J)
    assert ann.get("/api/overview").json()["groups"][0]["lock"] is True
    assert admin.get("/api/overview").json()["groups"][0]["lock"] is False


def test_cannot_touch_other_teachers_things(world):
    admin, ann, bob, keys = world
    enroll(ann, keys["ann"], "a1")
    mid = ann.get("/api/overview").json()["groups"][0]["machines"][0]["id"]
    sid = ann.post("/api/setups", json={"name": "s", "steps": STEPS}, headers=J).json()["id"]
    assert bob.post(f"/api/machines/{mid}", json={"group": "x"}, headers=J).status_code == 404
    bob.delete(f"/api/machines/{mid}", headers=J)
    assert len(ann.get("/api/overview").json()["groups"][0]["machines"]) == 1
    assert bob.get("/api/setups").json() == []
    assert bob.post(f"/api/setups?id={sid}", json={"name": "s", "steps": STEPS}, headers=J).status_code == 404
    bob.delete(f"/api/setups/{sid}", headers=J)
    assert len(ann.get("/api/setups").json()) == 1
    bob.post("/api/groups/313", json={"lock": True}, headers=J)   # bob has no machines there; job on ann's group impossible
    assert bob.post(f"/api/setups/{sid}/run", json={"group": "313"}, headers=J).status_code == 404
    bob.post("/api/setups", json={"name": "mine", "steps": STEPS}, headers=J)
    bsid = [s for s in bob.get("/api/setups").json() if s["name"] == "mine"][0]["id"]
    assert bob.post(f"/api/setups/{bsid}/run", json={"group": "313"}, headers=J).status_code == 409   # no machines of his
    assert ann.post(f"/api/setups/{bsid}/run", json={"group": "313"}, headers=J).status_code == 404   # not her setup
    assert ann.post(f"/api/setups/{sid}/run", json={"group": "313"}, headers=J).status_code == 200
    assert bob.get("/api/jobs").json() == [] and len(ann.get("/api/jobs").json()) == 1
    assert "a1" not in bob.get("/api/events.csv").text
    bob.post("/api/events/clear", json={}, headers=J)   # clears only his own


def test_wrong_key_and_machine_name_takeover(world):
    admin, ann, bob, keys = world
    assert enroll(ann, "nope-nope-nope-1", "a1").status_code == 403
    assert enroll(ann, keys["ann"], "a1").status_code == 200
    assert enroll(bob, keys["bob"], "a1").status_code == 409     # same hostname, other teacher
    assert enroll(ann, keys["ann"], "a1").status_code == 200     # re-enrol own machine is fine


def test_admin_only_and_login_rules(world):
    admin, ann, bob, keys = world
    assert ann.get("/api/teachers").status_code == 403
    assert ann.post("/api/teachers", json={"name": "x1", "password": "password123"}, headers=J).status_code == 403
    assert admin.post("/api/teachers", json={"name": "admin", "password": "password123"}, headers=J).status_code == 400
    assert admin.post("/api/teachers", json={"name": "ann", "password": "password123"}, headers=J).status_code == 409
    assert admin.post("/api/teachers", json={"name": "cy", "password": "short"}, headers=J).status_code == 400
    assert ann.get("/api/me").json() == {"name": "ann", "admin": False}
    assert admin.get("/api/me").json()["admin"] is True
    assert TestClient(panel.app, base_url="https://testserver").post(
        "/api/login", json={"user": "ann", "password": "teacher-pass"}).status_code == 401   # admin password is not a teacher password
    assert TestClient(panel.app, base_url="https://testserver").post(
        "/api/login", json={"user": "ghost", "password": "whatever-1"}).status_code == 401


def test_password_reset_and_delete_account(world):
    admin, ann, bob, keys = world
    tid = [t["id"] for t in admin.get("/api/teachers").json() if t["name"] == "ann"][0]
    enroll(ann, keys["ann"], "a1")
    assert admin.post(f"/api/teachers/{tid}/password", json={"password": "brand-new-pw"}, headers=J).status_code == 200
    fresh = TestClient(panel.app, base_url="https://testserver")
    assert fresh.post("/api/login", json={"user": "ann", "password": "ann-password"}).status_code == 401
    assert fresh.post("/api/login", json={"user": "ann", "password": "brand-new-pw"}).status_code == 200
    assert admin.delete(f"/api/teachers/{tid}", headers=J).status_code == 200
    assert ann.get("/api/overview").status_code == 401           # signed out at once
    assert enroll(bob, keys["ann"], "z1").status_code == 403     # her key died with her
    with panel.db() as d:
        assert d.execute("SELECT COUNT(*) n FROM machines WHERE owner=?", (tid,)).fetchone()["n"] == 0


def test_old_database_is_migrated(tmp_path):
    f = tmp_path / "old.db"
    d = sqlite3.connect(f)
    d.executescript("""
      CREATE TABLE groups(name TEXT PRIMARY KEY, lock INT NOT NULL DEFAULT 0, strict INT NOT NULL DEFAULT 0,
        allow_hosts TEXT NOT NULL DEFAULT '', notify INT NOT NULL DEFAULT 0, lock_since REAL NOT NULL DEFAULT 0, updated REAL NOT NULL DEFAULT 0);
      INSERT INTO groups(name, lock) VALUES('313', 1);
      CREATE TABLE machines(id INTEGER PRIMARY KEY AUTOINCREMENT, hostname TEXT NOT NULL, os TEXT NOT NULL, grp TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE, created REAL, last_seen REAL DEFAULT 0, state TEXT DEFAULT 'off', users TEXT DEFAULT '',
        ip TEXT DEFAULT '', version TEXT DEFAULT '', UNIQUE(hostname, os));
      INSERT INTO machines(hostname, os, grp, token_hash) VALUES('pc', 'linux', '313', 'h');
      CREATE TABLE setups(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, steps TEXT NOT NULL, updated REAL);
      INSERT INTO setups(name, steps) VALUES('s', '[]');
      CREATE TABLE jobs(id INTEGER PRIMARY KEY AUTOINCREMENT, setup_name TEXT NOT NULL, grp TEXT NOT NULL, mode TEXT NOT NULL, steps TEXT NOT NULL, created REAL);
    """)
    d.row_factory = sqlite3.Row
    d.isolation_level = None
    panel.migrate(d)
    assert d.execute("SELECT owner, name, lock FROM groups").fetchone()[:] == (0, "313", 1)
    assert d.execute("SELECT owner FROM machines").fetchone()[0] == 0
    assert d.execute("SELECT owner, name FROM setups").fetchone()[:] == (0, "s")
    d.execute("INSERT INTO groups(owner, name) VALUES(5, '313')")   # same name for another owner now works
    panel.migrate(d)   # running twice changes nothing


def test_sync_status_and_machine_log(world):
    admin, ann, bob, keys = world
    tok = enroll(ann, keys["ann"], "a1").json()["token"]
    H = {"authorization": "Bearer " + tok, **J}
    poll = lambda body: ann.post("/api/agent/poll", json=body, headers=H)
    sync = lambda: ann.get("/api/overview").json()["groups"][0]["machines"][0]["sync"]
    poll({"state": "off", "applied": {"strict": False, "hosts": ""}})
    assert sync() == "ok"                                   # lock off, machine open: in line
    ann.post("/api/groups/313", json={"lock": True, "allow_hosts": "a.lu b.lu"}, headers=J)
    assert sync() == "pending"                              # saved, machine has not applied it yet
    poll({"state": "on", "applied": {"strict": False, "hosts": "a.lu"}})
    assert sync() == "pending"                              # old list still enforced
    poll({"state": "on", "applied": {"strict": False, "hosts": "a.lu  b.lu"}})
    assert sync() == "ok"
    poll({"state": "on"})                                   # old agent reports nothing
    assert sync() == "unknown"
    poll({"state": "on", "events": [{"t": 1, "kind": "attempt", "text": "x"}], "applied": {"strict": False, "hosts": "a.lu b.lu"}})
    mid = ann.get("/api/overview").json()["groups"][0]["machines"][0]["id"]
    assert [e["text"] for e in ann.get(f"/api/machines/{mid}/events").json()] == ["x"]
    assert bob.get(f"/api/machines/{mid}/events").status_code == 404


def test_app_center_adds_fixed_hosts(world):
    admin, ann, bob, keys = world
    tok = enroll(ann, keys["ann"], "a1").json()["token"]
    H = {"authorization": "Bearer " + tok, **J}
    ann.post("/api/groups/313", json={"lock": True, "allow_hosts": "moodle.lu"}, headers=J)
    assert ann.post("/api/agent/poll", json={}, headers=H).json()["allow_hosts"] == "moodle.lu"
    ann.post("/api/groups/313", json={"appstore": True}, headers=J)
    hosts = ann.post("/api/agent/poll", json={}, headers=H).json()["allow_hosts"].split()
    assert hosts[0] == "moodle.lu" and "api.snapcraft.io" in hosts and len(hosts) == len(set(hosts))
    assert ann.get("/api/overview").json()["groups"][0]["appstore"] is True
    assert bob.get("/api/overview").json()["groups"] == []
    assert panel.ALLOW_RE.fullmatch(" ".join(hosts))   # what the agent will accept


def test_machine_label(world):
    admin, ann, bob, keys = world
    enroll(ann, keys["ann"], "a1")
    mid = ann.get("/api/overview").json()["groups"][0]["machines"][0]["id"]
    assert ann.post(f"/api/machines/{mid}", json={"label": " Desk 12 "}, headers=J).status_code == 200
    m = ann.get("/api/overview").json()["groups"][0]["machines"][0]
    assert m["label"] == "Desk 12" and m["hostname"] == "a1"
    assert ann.post(f"/api/machines/{mid}", json={"label": "<b>"}, headers=J).status_code == 400
    assert ann.post(f"/api/machines/{mid}", json={"label": "x" * 41}, headers=J).status_code == 400
    assert bob.post(f"/api/machines/{mid}", json={"label": "mine"}, headers=J).status_code == 404
    assert ann.post(f"/api/machines/{mid}", json={"group": "314"}, headers=J).status_code == 200   # label kept
    assert ann.get("/api/overview").json()["groups"][-1]["machines"][0]["label"] == "Desk 12"


def test_tamper_flag_in_overview(world):
    admin, ann, bob, keys = world
    tok = enroll(ann, keys["ann"], "a1").json()["token"]
    ann.post("/api/groups/313", json={"lock": True}, headers=J)
    m = lambda: ann.get("/api/overview").json()["groups"][0]["machines"][0]["tamper"]
    assert m() is False
    ann.post("/api/agent/poll", json={"events": [{"t": time.time(), "kind": "tamper", "text": "rules removed"}]},
             headers={"authorization": "Bearer " + tok, **J})
    assert m() is True
