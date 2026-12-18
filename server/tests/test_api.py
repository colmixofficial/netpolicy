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
        for t in ("events", "machines", "groups", "setups", "jobs", "job_results", "teachers"):
            d.execute(f"DELETE FROM {t}")
    panel._fails.clear()
    return TestClient(panel.app, base_url="https://testserver")


def login(c):
    assert c.post("/api/login", json={"password": "teacher-pass"}).status_code == 200


def enroll(c, host="pc1", os_="linux", group="313", **extra):
    r = c.post("/api/agent/enroll", json={"key": "enroll-key-123456", "hostname": host, "os": os_, "group": group, **extra})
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
    a = enroll(c)
    b = enroll(c, prev=a["token"])   # connect run again on the same machine
    assert a["id"] == b["id"]
    assert poll(c, a["token"]).status_code == 401
    assert poll(c, b["token"]).status_code == 200


def test_clone_gets_own_name_and_token(c):
    a = enroll(c)
    b = enroll(c)                          # same hostname, no prev token: a cloned VM
    assert a["id"] != b["id"]
    assert poll(c, a["token"], boot="A").status_code == 200
    assert poll(c, b["token"], boot="B").status_code == 200
    login(c)
    names = sorted(m["hostname"] for g in c.get("/api/overview").json()["groups"] for m in g["machines"])
    assert names == ["pc1", "pc1-2"]


def test_shared_token_two_boots_gets_own_row(c):
    login(c)
    a = enroll(c)
    assert poll(c, a["token"], boot="A").status_code == 200
    r = poll(c, a["token"], boot="B").json()   # a clone polls inside the window: new token, new row marked as clone
    assert r["token"] and r["token"] != a["token"]
    assert poll(c, r["token"], boot="B").status_code == 200
    ms = {m["hostname"]: m for g in c.get("/api/overview").json()["groups"] for m in g["machines"]}
    assert set(ms) == {"pc1", "pc1-2"} and ms["pc1-2"]["clone"] and not ms["pc1"]["clone"]


def test_local_pc_name_sets_label_once(c):
    login(c)
    t = enroll(c)["token"]
    poll(c, t, name="Saal PC 1")
    m = lambda: c.get("/api/overview").json()["groups"][0]["machines"][0]
    assert m()["label"] == "Saal PC 1"
    assert c.post(f"/api/machines/{m()['id']}", json={"label": "Teacher edit"}, headers=J).status_code == 200
    poll(c, t, name="Saal PC 1")   # same name again: the panel edit stays
    assert m()["label"] == "Teacher edit"
    poll(c, t, name="<bad>")       # invalid name ignored
    assert m()["label"] == "Teacher edit"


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
    assert poll(c, t).json() == {"lock": False, "strict": False, "allow_hosts": "", "notify": False, "applog": False, "weblog": False, "inspect": None, "poll": 5, "jobs": []}
    c.post("/api/groups/313", json={"lock": True, "strict": True, "allow_hosts": "academy.lam.lu"}, headers=J)
    c.post("/api/groups/313", json={"notify": True}, headers=J)
    assert poll(c, t).json()["notify"] is True
    c.post("/api/groups/313", json={"notify": False}, headers=J)
    assert poll(c, t).json() == {"lock": True, "strict": True, "allow_hosts": "academy.lam.lu", "notify": False, "applog": False, "weblog": False, "inspect": None, "poll": 5, "jobs": []}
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


GOOD = [{"type": "dir", "path": "/exam/files", "mode": "755"},
        {"type": "file", "path": "/exam/files/a.txt", "content": "hi", "owner": "student", "group": "pupils"},
        {"type": "group", "name": "pupils"}, {"type": "user", "name": "student", "password": "pw", "groups": ["pupils"]},
        {"type": "delete", "path": "/home/student/old"}, {"type": "user_del", "name": "old"}, {"type": "group_del", "name": "oldg"}]
BAD_STEPS = [{"type": "dir", "path": "/etc/cron.d"}, {"type": "dir", "path": "/exam/../etc"}, {"type": "dir", "path": "exam/x"},
             {"type": "file", "path": "/home/x/$(id)"}, {"type": "file", "path": "/exam/a", "mode": "9999"},
             {"type": "delete", "path": "/home/student"}, {"type": "delete", "path": "/home"}, {"type": "user", "name": "Root"},
             {"type": "user", "name": "a;b"}, {"type": "user", "name": "x", "groups": ["sudo"]}, {"type": "group", "name": "docker"},
             {"type": "user", "name": "x", "password": "a\nb"}, {"type": "bash", "cmd": "id"}, {"type": "dir", "path": "/exam/a b/\n"},
             {"type": "file", "path": "/exam/a", "content": "x" * 70000}]


def test_setup_validation(c):
    login(c)
    for st in BAD_STEPS:
        r = c.post("/api/setups", json={"name": "x", "steps": [st]}, headers=J)
        assert r.status_code == 400, st
    assert c.post("/api/setups", json={"name": "x", "steps": []}, headers=J).status_code == 400
    assert c.post("/api/setups", json={"name": "x", "steps": [GOOD[0], BAD_STEPS[0]]}, headers=J).json()["detail"].startswith("step 2")
    assert c.post("/api/setups", json={"name": "ok", "steps": GOOD}, headers=J).status_code == 200


def test_setup_validate_lists_every_error(c):
    assert c.post("/api/setups/validate", json={"name": "", "steps": GOOD}, headers=J).status_code == 401
    login(c)
    v = lambda steps: c.post("/api/setups/validate", json={"name": "", "steps": steps}, headers=J).json()["errors"]
    assert v(GOOD) == []
    assert v([BAD_STEPS[0], GOOD[0], BAD_STEPS[1]]) == [f"step 1: {_err(BAD_STEPS[0])}", f"step 3: {_err(BAD_STEPS[1])}"]
    assert v([]) == ["1 to 100 steps required"] and v("x") == ["1 to 100 steps required"]
    assert c.get("/api/setups").json() == []                    # nothing saved


def _err(st):
    try:
        panel.validate_step(st)
    except ValueError as e:
        return str(e)


def test_setup_job_flow(c):
    login(c)
    t1 = enroll(c, "pc1")["token"]; t2 = enroll(c, "pc2")["token"]; enroll(c, "winpc", "windows")
    sid = c.post("/api/setups", json={"name": "Exam", "steps": GOOD}, headers=J).json()["id"]
    assert c.post("/api/setups", json={"name": "Exam", "steps": GOOD}, headers=J).status_code == 409
    assert c.post(f"/api/setups/{sid}/run", json={"group": "nope"}, headers=J).status_code == 409
    assert c.post(f"/api/setups/{sid}/run", json={"group": "313", "mode": "x"}, headers=J).status_code == 400
    run = c.post(f"/api/setups/{sid}/run", json={"group": "313", "mode": "apply"}, headers=J).json()
    assert run["machines"] == 2                              # the Windows PC is skipped
    job = poll(c, t1).json()["jobs"][0]
    assert job["id"] == run["job"] and job["mode"] == "apply" and len(job["steps"]) == len(GOOD)
    assert poll(c, t1, results=[{"job": job["id"], "ok": True, "log": "1 ok"}]).json()["jobs"] == []   # done: not offered again
    poll(c, t2, results=[{"job": job["id"], "ok": False, "log": "2 FAILED: x"}])
    jobs = c.get("/api/jobs").json()
    assert {r["hostname"]: r["status"] for r in jobs[0]["results"]} == {"pc1": "ok", "pc2": "failed"}
    assert poll(c, t2, results=[{"job": job["id"], "ok": True, "log": "late"}]).status_code == 200
    assert {r["status"] for r in c.get("/api/jobs").json()[0]["results"]} == {"ok", "failed"}   # a result is final
    assert c.delete(f"/api/setups/{sid}", headers=J).status_code == 200
    assert c.get("/api/jobs").json()[0]["setup_name"] == "Exam"     # the job keeps its own copy of the steps


def test_app_log_switch_and_events(c):
    login(c)
    t = enroll(c)["token"]
    assert poll(c, t).json()["applog"] is False
    assert c.post("/api/groups/313", json={"applog": True}, headers=J).status_code == 200
    assert poll(c, t, events=[{"t": time.time(), "kind": "app", "text": "opened firefox (s1)"}]).json()["applog"] is True
    assert not any(e["kind"] == "app" for e in c.get("/api/overview").json()["events"])   # first load leaves app lines out
    assert c.get("/api/overview").json()["groups"][0]["applog"] is True


def test_logout_reboot_steps_have_no_fields(c):
    from app import validate_steps
    assert validate_steps([{"type": "logout", "path": "/etc", "x": 1}, {"type": "reboot"}]) == [{"type": "logout"}, {"type": "reboot"}]


def test_agent_script_needs_token_and_update_job(c, tmp_path, monkeypatch):
    login(c)
    s = tmp_path / "netpolicy.sh"; s.write_text("#!/bin/bash\nVERSION=7.1\n")
    monkeypatch.setattr(panel, "AGENT_SCRIPT", s)
    assert c.get("/api/agent/script").status_code == 401
    t = enroll(c)["token"]
    assert c.get("/api/agent/script", headers={"authorization": f"Bearer {t}"}).text.startswith("#!/bin/bash")
    assert c.get("/api/overview").json()["agent_version"] == "7.1"
    r = c.post("/api/groups/313/update", headers=J).json()
    assert r["machines"] == 1 and r["version"] == "7.1"
    assert poll(c, t).json()["jobs"][0]["steps"] == [{"type": "update"}]
    assert c.post("/api/groups/empty/update", headers=J).status_code == 409


def test_inspector_request_answer_and_scoping(c):
    login(c)
    t = enroll(c)["token"]
    mid = c.get("/api/overview").json()["groups"][0]["machines"][0]["id"]
    assert c.post(f"/api/machines/{mid}/inspect", json={"path": "/etc"}, headers=J).status_code == 400
    assert c.post(f"/api/machines/{mid}/inspect", json={"path": "/home/../etc"}, headers=J).status_code == 400
    assert c.post(f"/api/machines/{mid}/inspect", json={"path": "/home/"}, headers=J).json()["req"] == 1
    want = poll(c, t).json()["inspect"]
    assert want == {"id": 1, "path": "/home"}
    ans = {"id": 1, "path": "/home", "users": [{"name": "s1", "uid": 1001, "home": "/home/s1", "groups": ["s1"]}],
           "groups": [{"name": "s1", "gid": 1001, "members": []}],
           "entries": [{"name": "s1", "type": "weird", "owner": "s1", "group": "s1", "mode": "755", "size": 4096}] * 400}
    assert poll(c, t, inspect=ans).json()["inspect"] is None
    r = c.get(f"/api/machines/{mid}/inspect").json()
    assert r["done"] == 1 and r["result"]["users"][0]["name"] == "s1" and len(r["result"]["entries"]) == 300
    assert r["result"]["entries"][0]["type"] == "file"
    poll(c, t, inspect={"id": 99, "path": "/", "users": [{"name": "evil"}]})   # an answer nobody asked for is ignored
    assert c.get(f"/api/machines/{mid}/inspect").json()["result"]["users"][0]["name"] == "s1"
    # another teacher's machine and Windows machines are not reachable
    assert c.get("/api/machines/9999/inspect").status_code == 404
    w = enroll(c, host="win1", os_="windows")
    wid = [m for g in c.get("/api/overview").json()["groups"] for m in g["machines"] if m["hostname"] == "win1"][0]["id"]
    assert c.post(f"/api/machines/{wid}/inspect", json={"path": "/"}, headers=J).status_code == 409


def test_manual_steps_run_on_one_machine_only(c):
    login(c)
    a, b = enroll(c, host="pc1"), enroll(c, host="pc2")
    ids = {m["hostname"]: m["id"] for g in c.get("/api/overview").json()["groups"] for m in g["machines"]}
    r = c.post(f"/api/machines/{ids['pc1']}/steps", json={"steps": [{"type": "dir", "path": "/exam/x"}]}, headers=J)
    assert r.status_code == 200
    assert poll(c, a["token"]).json()["jobs"][0]["steps"][0]["path"] == "/exam/x"
    assert poll(c, b["token"]).json()["jobs"] == []
    assert c.post(f"/api/machines/{ids['pc1']}/steps", json={"steps": [{"type": "dir", "path": "/etc/x"}]}, headers=J).status_code == 400


def test_windows_download_has_server_key_group_and_all_files(c, monkeypatch):
    import io, zipfile
    monkeypatch.setattr(panel, "WINDOWS_DIR", __import__("pathlib").Path(__file__).resolve().parents[2] / "windows")
    assert c.get("/api/ExamLock-windows.zip").status_code == 401
    login(c)
    r = c.get("/api/Start-ExamLock.cmd?group=Saal 1")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    assert "set KEY=enroll-key-123456\r\n" in r.text and "set GROUP=Saal 1\r\n" in r.text and "set SERVER=http" in r.text
    assert r.text.count("set KEY=") == 1 and "set SERVER=\r\n" not in r.text
    z = zipfile.ZipFile(io.BytesIO(c.get("/api/ExamLock-windows.zip?group=313").content))
    assert sorted(z.namelist()) == ["ExamLock/ExamLock.ps1", "ExamLock/Start-ExamLock.cmd", "ExamLock/Stop-ExamLock.cmd", "ExamLock/page/index.html"]
    assert b"set GROUP=313\r\n" in z.read("ExamLock/Start-ExamLock.cmd")
    assert c.get("/api/Start-ExamLock.cmd?group=a;b").status_code == 400


def test_software_steps_admin_only_and_checked(c):
    from app import validate_steps
    good = [{"type": "apt_update"}, {"type": "apt_upgrade"}, {"type": "pkg_install", "pkgs": ["vlc", "libc++1"]},
            {"type": "pkg_remove", "via": "snap", "pkgs": ["chromium"]}]
    assert [s["type"] for s in validate_steps(good, True)] == [s["type"] for s in good]
    for bad_step in ({"type": "pkg_install", "pkgs": ["vlc; rm -rf /"]}, {"type": "pkg_install", "pkgs": []},
                     {"type": "pkg_install", "pkgs": ["-oAPT::x=1"]}, {"type": "pkg_install", "via": "pip", "pkgs": ["a"]}):
        with pytest.raises(Exception):
            validate_steps([bad_step], True)
    login(c)   # admin
    assert c.post("/api/setups", json={"name": "sw", "steps": good}, headers=J).status_code == 200
    assert c.post("/api/setups/validate", json={"name": "x", "steps": [{"type": "apt_upgrade"}]}, headers=J).json()["errors"] == []
    c.post("/api/teachers", json={"name": "t1", "password": "tt1-password"}, headers=J)
    c.cookies.clear()
    assert c.post("/api/login", json={"user": "t1", "password": "tt1-password"}).status_code == 200
    assert c.post("/api/setups", json={"name": "sw", "steps": good}, headers=J).status_code == 400
    assert c.post("/api/setups/validate", json={"name": "x", "steps": [{"type": "apt_upgrade"}]}, headers=J).json()["errors"]


def test_web_log_switch_and_purge(c):
    import app as A
    login(c)
    t = enroll(c)["token"]
    assert poll(c, t).json()["weblog"] is False
    assert c.post("/api/groups/313", json={"weblog": True}, headers=J).status_code == 200
    assert poll(c, t).json()["weblog"] is True
    old = time.time() - 15 * 86400
    with A.db() as d:
        d.execute("INSERT INTO events(machine_id, t, kind, text) VALUES(1, ?, 'web', 'visited old.example')", (old,))
        d.execute("INSERT INTO events(machine_id, t, kind, text) VALUES(1, ?, 'attempt', 'keep')", (old,))
    A._purged = 0
    poll(c, t, events=[{"t": time.time(), "kind": "web", "text": "visited a.example"}])
    with A.db() as d:
        kinds = [(r["kind"], r["text"]) for r in d.execute("SELECT kind, text FROM events ORDER BY id")]
    assert ("web", "visited old.example") not in kinds and ("attempt", "keep") in kinds and ("web", "visited a.example") in kinds


def test_fresh_enroll_never_takes_over_a_name(c):
    t0 = enroll(c, host="img")["token"]
    with panel.db() as d:
        d.execute("UPDATE machines SET last_seen=?, created=?", (time.time() - 3600, time.time() - 3600))   # long offline
    a, b = enroll(c, host="img", fresh=True), enroll(c, host="img", fresh=True)
    assert a["id"] != b["id"]
    assert poll(c, t0).status_code == 200            # the first machine still has its row
    with panel.db() as d:
        assert sorted(r["hostname"] for r in d.execute("SELECT hostname FROM machines")) == ["img", "img-2", "img-3"]
