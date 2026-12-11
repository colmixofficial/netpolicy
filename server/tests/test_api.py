import os, sys, time
os.environ.update(ADMIN_PASSWORD="teacher-pass", ENROLL_KEY="enroll-key-123456", SESSION_SECRET="s" * 32,
                  DB_PATH=os.path.join(os.environ.get("TMPDIR", "/tmp"), f"examlock-test-{os.getpid()}.db"))
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
from fastapi.testclient import TestClient
import app as panel

J = {"content-type": "application/json"}


@pytest.fixture()
def c():
    with panel.db() as d:
        for t in ("events", "machines", "groups"):
            d.execute(f"DELETE FROM {t}")
    panel._fails.clear()
    return TestClient(panel.app, base_url="https://testserver")


def login(c):
    assert c.post("/api/login", json={"password": "teacher-pass"}).status_code == 200


def enroll(c, host="pc1", os_="linux", group="313"):
    r = c.post("/api/agent/enroll", json={"key": "enroll-key-123456", "hostname": host, "os": os_, "group": group})
    assert r.status_code == 200, r.text
    return r.json()


def poll(c, token, **body):
    return c.post("/api/agent/poll", json={"state": "off", **body}, headers={"authorization": f"Bearer {token}"})


def test_refuses_weak_config():
    import subprocess
    r = subprocess.run([sys.executable, "-c", "import app"], cwd=os.path.dirname(os.path.dirname(__file__)),
                       env={"PATH": os.environ["PATH"], "ADMIN_PASSWORD": "short", "ENROLL_KEY": "x"}, capture_output=True)
    assert r.returncode != 0


def test_enroll_key(c):
    r = c.post("/api/agent/enroll", json={"key": "nope", "hostname": "pc1", "os": "linux", "group": "313"})
    assert r.status_code == 403
    assert enroll(c)["token"]


def test_reenroll_replaces_token(c):
    a, b = enroll(c), enroll(c)
    assert a["id"] == b["id"]
    assert poll(c, a["token"]).status_code == 401
    assert poll(c, b["token"]).status_code == 200


def test_poll_bad_token(c):
    assert poll(c, "garbage").status_code == 401
    assert c.post("/api/agent/poll", json={"state": "off"}).status_code == 401


def test_validation_rejects_injection(c):
    k = "enroll-key-123456"
    for bad in ({"hostname": "$(reboot)"}, {"group": "$(reboot)"}, {"group": "a;b"}, {"os": "mac"}, {"group": "all"}, {"group": ".."}, {"group": ".."}):
        body = {"key": k, "hostname": "pc1", "os": "linux", "group": "313", **bad}
        assert c.post("/api/agent/enroll", json=body).status_code == 400, bad
    login(c)
    enroll(c)
    for v in ("$(reboot)", "a.lu; rm -rf /", "a.lu`id`", "a.lu\nb.lu;"):
        assert c.post("/api/groups/313", json={"allow_hosts": v}, headers=J).status_code == 400, v
    assert c.post("/api/groups/$(reboot)", json={"lock": True}, headers=J).status_code == 400
    assert c.post("/api/groups/313", json={"allow_hosts": "a.lu  b-c.org"}, headers=J).status_code == 200


def test_events_stored_and_counted(c):
    login(c)
    t = enroll(c)["token"]
    c.post("/api/groups/313", json={"lock": True}, headers=J)
    now = time.time() + 0.01   # events after the lock went on
    ev = [{"t": now, "kind": "attempt", "text": "searched 'x' on www.google.com"},
          {"t": now - 10 * 86400, "kind": "tamper", "text": "old clock"}, {"t": now, "kind": "weird", "text": "y" * 999}]
    assert poll(c, t, state="on", users="313USER04", events=ev).json()["lock"] is True
    assert poll(c, t, users="313USER04", events={"t": now, "kind": "attempt", "text": "single object"}).status_code == 200
    o = c.get("/api/overview").json()
    m = o["groups"][0]["machines"][0]
    assert m["online"] and m["attempts"] == 2 and m["users"] == "313USER04" and m["state"] == "off"
    kinds = [(e["kind"], len(e["text"])) for e in o["events"]]
    assert ("info", 300) in kinds and ("tamper", 9) in kinds
    assert abs([e for e in o["events"] if e["kind"] == "tamper"][0]["t"] - now) < 5   # clock far off -> server time
    assert c.get(f"/api/overview?after={o['last_id']}").json()["events"] == []


def test_toggle_settings_reach_agent(c):
    login(c)
    t = enroll(c)["token"]
    assert poll(c, t).json() == {"lock": False, "strict": False, "allow_hosts": "", "poll": 5}
    c.post("/api/groups/313", json={"lock": True, "strict": True, "allow_hosts": "academy.lam.lu"}, headers=J)
    assert poll(c, t).json() == {"lock": True, "strict": True, "allow_hosts": "academy.lam.lu", "poll": 5}
    c.post("/api/groups/all", json={"lock": False}, headers=J)
    assert poll(c, t).json()["lock"] is False


def test_login_required_and_json_only(c):
    assert c.get("/api/overview").status_code == 401
    assert c.post("/api/login", json={"password": "wrong"}).status_code == 401
    login(c)
    assert c.get("/api/overview").status_code == 200
    assert c.post("/api/groups/313", content="lock=1", headers={"content-type": "application/x-www-form-urlencoded"}).status_code == 415
    assert c.post("/api/logout", json={}).status_code == 200


def test_login_throttle(c):
    for _ in range(5):
        c.post("/api/login", json={"password": "wrong"})
    assert c.post("/api/login", json={"password": "teacher-pass"}).status_code == 429


def test_forged_and_expired_cookie(c):
    for cookie in ("1.abc", f"{int(time.time()) - 5}.{panel.sign(int(time.time()) - 5).split('.')[1]}", "junk"):
        c.cookies.clear()
        c.cookies.set("session", cookie)
        assert c.get("/api/overview").status_code == 401


def test_group_machine_management(c):
    login(c)
    mid = enroll(c)["id"]
    assert c.delete("/api/groups/313", headers=J).status_code == 409
    assert c.post(f"/api/machines/{mid}", json={"group": "314"}, headers=J).status_code == 200
    assert c.delete("/api/groups/313", headers=J).status_code == 200
    assert [g["name"] for g in c.get("/api/overview").json()["groups"]] == ["314"]
    assert c.delete(f"/api/machines/{mid}", headers=J).status_code == 200
    assert c.delete("/api/groups/314", headers=J).status_code == 200


def test_csv_and_clear(c):
    login(c)
    t = enroll(c)["token"]
    poll(c, t, events=[{"t": time.time(), "kind": "attempt", "text": "=HYPERLINK(1)"}])
    body = c.get("/api/events.csv").text
    assert "'=HYPERLINK(1)" in body and body.startswith("time,group,machine,kind,text")
    c.post("/api/events/clear", json={"group": "313"}, headers=J)
    assert c.get("/api/overview").json()["events"] == []


def test_offline_after_20s(c):
    login(c)
    t = enroll(c)["token"]
    poll(c, t)
    with panel.db() as d:
        d.execute("UPDATE machines SET last_seen=?", (time.time() - 30,))
    assert c.get("/api/overview").json()["groups"][0]["machines"][0]["online"] is False


def test_healthz_and_headers(c):
    r = c.get("/healthz")
    assert r.json() == {"ok": True} and "frame-ancestors 'none'" in r.headers["content-security-policy"]
