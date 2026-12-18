"""Integration test: agent.py (extracted from netpolicy.sh) against the real panel, with a fake lock."""
import importlib.util, json, os, pathlib, re, socket, stat, sys, threading, time
import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
os.environ.update(ADMIN_PASSWORD="teacher-pass", ENROLL_KEY="enroll-key-123456", SESSION_SECRET="s" * 32,
                  DB_PATH=os.path.join(os.environ.get("TMPDIR", "/tmp"), f"examlock-agent-{os.getpid()}.db"))
sys.path.insert(0, str(ROOT / "server"))
import app as panel          # noqa: E402
import httpx                 # noqa: E402
import uvicorn               # noqa: E402


@pytest.fixture(scope="module")
def url():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(panel.app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=srv.run, daemon=True).start()
    while not srv.started:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True


@pytest.fixture()
def teacher(url):
    with panel.db() as d:
        for t in ("events", "machines", "groups", "setups", "jobs", "job_results", "teachers"):
            d.execute(f"DELETE FROM {t}")
    panel._fails.clear()
    tok = panel.sign(int(time.time()) + 600)
    return httpx.Client(base_url=url, headers={"cookie": f"session={tok}", "content-type": "application/json"})


@pytest.fixture()
def agent(tmp_path, url, teacher):   # teacher first: it resets the database
    src = (ROOT / "netpolicy.sh").read_text()
    code = re.search(r"cat > \"\$AGENT_PY\" <<'PYEOF'\n(.*?)\nPYEOF\n", src, re.S).group(1).replace("@VERSION@", "9.9")
    (tmp_path / "agent_src.py").write_text(code)
    hidden, run = tmp_path / "hidden", tmp_path / "run"
    hidden.mkdir(); run.mkdir()
    state = tmp_path / "state"; calls = tmp_path / "calls"
    state.write_text("off")
    fake = tmp_path / "netpolicy"      # stands in for /usr/local/sbin/netpolicy
    fake.write_text(f"""#!/bin/sh
echo "$1 $2 STRICT=$STRICT HOSTS=$ALLOW_HOSTS TOKEN=$NETPOLICY_AGENT_TOKEN" >> {calls}
[ "$2" = on ] && echo on > {state} && printf 'STRICT="%s"\\nALLOW_HOSTS="%s"\\n' "$STRICT" "$ALLOW_HOSTS" > {hidden}/config
[ "$2" = off ] && echo off > {state}
exit 0
""")
    fake.chmod(0o755)
    env = {"NETPOLICY_HIDDEN": str(hidden), "NETPOLICY_RUN": str(run), "NETPOLICY_BIN": str(fake)}
    os.environ.update(env)
    spec = importlib.util.spec_from_file_location("agent_under_test", tmp_path / "agent_src.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    mod.is_active = lambda: state.read_text().strip() == "on"
    mod.users = lambda: "313USER04"
    sys.argv = ["agent.py", "enroll", url, "313"]
    os.environ["NETPOLICY_ENROLL_KEY"] = "enroll-key-123456"
    mod.enroll()
    mod.calls, mod.hidden, mod.run, mod.state = calls, hidden, run, state
    mod.cfg = json.loads(mod.CFG.read_text())
    return mod


def read_calls(a):
    return a.calls.read_text().splitlines() if a.calls.exists() else []


def overview(t):
    return t.get("/api/overview").json()


def test_enroll_writes_private_config_and_machine_shows_up(agent, teacher):
    assert stat.S_IMODE(agent.CFG.stat().st_mode) == 0o600
    assert agent.cfg["group"] == "313"
    agent.step(agent.cfg)
    m = overview(teacher)["groups"][0]["machines"][0]
    assert m["online"] and m["users"] == "313USER04" and m["os"] == "linux" and m["version"] == "9.9"


def test_toggle_on_off_and_settings_change(agent, teacher):
    agent.step(agent.cfg)
    assert read_calls(agent) == []                       # lock off, panel says off: nothing to do
    teacher.post("/api/groups/313", json={"lock": True, "strict": True, "allow_hosts": "academy.lam.lu"})
    agent.step(agent.cfg)
    calls = read_calls(agent)
    assert len(calls) == 1 and calls[0].startswith("_apply on STRICT=1 HOSTS=academy.lam.lu TOKEN=" + agent.cfg["token"])
    agent.step(agent.cfg)
    assert len(read_calls(agent)) == 1                   # already matches: no second apply
    teacher.post("/api/groups/313", json={"strict": False})
    agent.step(agent.cfg)
    assert read_calls(agent)[-1].startswith("_apply on STRICT=0")
    teacher.post("/api/groups/313", json={"lock": False})
    agent.step(agent.cfg)
    assert read_calls(agent)[-1].startswith("_apply off") and agent.state.read_text().strip() == "off"
    agent.step(agent.cfg)                                # the next poll reports the new state
    assert overview(teacher)["groups"][0]["machines"][0]["state"] == "off"


def test_events_from_both_files_are_sent_once(agent, teacher):
    now = int(time.time())
    (agent.hidden / "events.tsv").write_text(f"{now}\ttamper\tguard: firewall rules were changed\n")
    (agent.run / "events.tsv").write_text(f"{now}\tattempt\tsearched \"python list sort\" on www.google.com\n{now}\tattempt\tpartial line")
    agent.step(agent.cfg); agent.step(agent.cfg)
    texts = [(e["kind"], e["text"]) for e in overview(teacher)["events"]]
    assert ("tamper", "guard: firewall rules were changed") in texts
    assert ("attempt", 'searched "python list sort" on www.google.com') in texts
    assert not any("partial" in t for _, t in texts) and len(texts) == 2
    with open(agent.run / "events.tsv", "a") as f:       # the line gets finished later
        f.write("\n")
    agent.step(agent.cfg)
    assert any("partial line" in e["text"] for e in overview(teacher)["events"])


def test_recreated_events_file_is_read_from_start(agent, teacher):
    f = agent.run / "events.tsv"
    now = int(time.time())
    f.write_text(f"{now}\tattempt\tfirst one that is long enough to move the offset\n")
    agent.step(agent.cfg)
    f.unlink(); f.write_text(f"{now}\tattempt\ta\n")       # service restart: new, shorter file
    agent.step(agent.cfg)
    assert sorted(e["text"] for e in overview(teacher)["events"]) == ["a", "first one that is long enough to move the offset"]


def test_panel_down_changes_nothing_and_keeps_events(agent, teacher):
    teacher.post("/api/groups/313", json={"lock": True})
    agent.step(agent.cfg)
    assert agent.state.read_text().strip() == "on"
    (agent.hidden / "events.tsv").write_text(f"{int(time.time())}\tattempt\twhile panel was away\n")
    good = agent.cfg["url"]
    agent.cfg["url"] = "http://127.0.0.1:9"              # nobody listens here
    assert agent.step(agent.cfg) == 10
    assert agent.state.read_text().strip() == "on" and len(read_calls(agent)) == 1
    agent.cfg["url"] = good
    agent.step(agent.cfg)
    assert any("while panel was away" in e["text"] for e in overview(teacher)["events"])


def test_invalid_allow_hosts_from_panel_is_ignored(agent):
    agent.apply(agent.cfg, {"lock": True, "strict": False, "allow_hosts": "$(reboot)"})
    assert read_calls(agent) == []


# ---- exam setups: steps run for real in a temp folder (owner = the current user) -------------------
import getpass, grp as _grp, pwd as _pwd


@pytest.fixture()
def work(agent, tmp_path, monkeypatch):
    me = getpass.getuser(); mygroup = _grp.getgrgid(os.getgid()).gr_name
    base = pathlib.Path("/tmp") / f"examlock-test-{os.getpid()}"
    monkeypatch.setattr(agent, "ROOTS", agent.ROOTS)
    yield agent, me, mygroup, base
    import shutil; shutil.rmtree(base, ignore_errors=True)


def job(steps, mode="apply", jid=1):
    return {"id": jid, "mode": mode, "steps": steps}


def test_dir_file_delete_and_reset(work):
    a, me, g, base = work
    steps = [{"type": "dir", "path": f"{base}/exam/files", "owner": me, "group": g, "mode": "750"},
             {"type": "file", "path": f"{base}/exam/files/README.txt", "content": "Hallo\n", "owner": me, "group": g, "mode": "640"}]
    r = a.run_job(job(steps))
    assert r["ok"], r["log"]
    assert (base / "exam/files/README.txt").read_text() == "Hallo\n"
    assert oct((base / "exam/files").stat().st_mode & 0o777) == "0o750" and oct((base / "exam/files/README.txt").stat().st_mode & 0o777) == "0o640"
    assert a.run_job(job(steps))["ok"]                                 # applying twice is fine
    assert a.run_job(job(steps, "reset"))["ok"] and not (base / "exam/files").exists()
    assert a.run_job(job([{"type": "dir", "path": f"{base}/x", "owner": me, "group": g}, {"type": "delete", "path": f"{base}/x"}]))["ok"]
    assert not (base / "x").exists()


def test_symlink_planted_by_a_student_is_not_followed(work):
    a, me, g, base = work
    outside = base.parent / f"examlock-outside-{os.getpid()}"
    outside.mkdir(); base.mkdir(exist_ok=True)
    try:
        (base / "link").symlink_to(outside)
        r = a.run_job(job([{"type": "file", "path": f"{base}/link/pwned.txt", "content": "x", "owner": me, "group": g}]))
        assert not r["ok"] and not (outside / "pwned.txt").exists()
        (base / "target.txt").symlink_to(outside / "secret"); (outside / "secret").write_text("keep")
        r = a.run_job(job([{"type": "file", "path": f"{base}/target.txt", "content": "new", "owner": me, "group": g}]))
        assert r["ok"] and (outside / "secret").read_text() == "keep" and (base / "target.txt").read_text() == "new"
        (base / "dirlink").symlink_to(outside)
        assert a.run_job(job([{"type": "delete", "path": f"{base}/dirlink"}]))["ok"] and outside.exists()   # link removed, not the target
    finally:
        import shutil; shutil.rmtree(outside, ignore_errors=True)


@pytest.mark.parametrize("step", [
    {"type": "dir", "path": "/etc/cron.d/x"}, {"type": "dir", "path": "/exam/../etc/x"}, {"type": "delete", "path": "/home/someone"},
    {"type": "delete", "path": "/tmp"}, {"type": "user", "name": "root"}, {"type": "user", "name": "x", "groups": ["sudo"]},
    {"type": "group", "name": "adm"}, {"type": "user_del", "name": "root"}, {"type": "user_del", "name": "nobody"},
    {"type": "dir", "path": "/exam/x\n"}, {"type": "bash", "cmd": "id"}, {"type": "file", "path": "/exam/a", "mode": "99"},
    {"type": "user", "name": "x", "password": "a\nb"}])
def test_agent_refuses_unsafe_steps(work, step):
    a = work[0]
    calls = []
    a.sh = lambda *cmd, stdin=None: calls.append(cmd)
    r = a.run_job(job([step]))
    assert not r["ok"] and calls == [], r["log"]


def test_user_group_commands(work):
    a = work[0]
    calls = []
    a.sh = lambda *cmd, stdin=None: calls.append((cmd, stdin))
    a.user_info = lambda n: None
    a.group_info = lambda n: type("G", (), {"gr_gid": 2000, "gr_name": n})() if n == "pupils" else None
    r = a.run_job(job([{"type": "group", "name": "pupils"}, {"type": "user", "name": "student", "password": "pw:1", "groups": ["pupils"]}]))
    assert r["ok"], r["log"]
    assert calls[0][0] == ("useradd", "-m", "-s", "/bin/bash", "-G", "pupils", "student") and calls[1] == (("chpasswd",), "student:pw:1\n")
    assert "pw:1" not in r["log"]
    a.user_info = lambda n: type("U", (), {"pw_uid": 2001})()
    calls.clear()
    assert a.run_job(job([{"type": "user", "name": "student"}], "reset"))["ok"] and calls == [(("userdel", "-r", "student"), None)]


def test_jobs_through_the_panel_and_results_survive_a_panel_outage(work, teacher):
    a, me, g, base = work
    teacher.post("/api/setups", json={"name": "T", "steps": [{"type": "dir", "path": f"{base}/via-panel", "owner": me, "group": g}]})
    sid = teacher.get("/api/setups").json()[0]["id"]
    a.step(a.cfg)
    assert teacher.post(f"/api/setups/{sid}/run", json={"group": "313"}).status_code == 200
    good = a.cfg["url"]
    assert a.step(a.cfg) == 1 and (base / "via-panel").is_dir()      # ran; results saved, not yet delivered
    a.cfg["url"] = "http://127.0.0.1:9"; a.step(a.cfg)
    assert a.RESULTS.exists()
    a.cfg["url"] = good; a.step(a.cfg)
    assert not a.RESULTS.exists()
    assert teacher.get("/api/jobs").json()[0]["results"][0]["status"] == "ok"
    assert a.step(a.cfg) == 5                                         # nothing offered again


def test_notify_only_on_real_change_with_fixed_text(agent, monkeypatch):
    sent = []
    monkeypatch.setattr(agent, "notify_users", lambda on: sent.append(on))
    agent.apply(agent.cfg, {"lock": True, "notify": True})    # off -> on
    agent.apply(agent.cfg, {"lock": True, "notify": True})    # already on: quiet
    agent.apply(agent.cfg, {"lock": False, "notify": False})  # off, notify disabled: quiet
    agent.apply(agent.cfg, {"lock": True, "notify": True})
    agent.apply(agent.cfg, {"lock": False, "notify": True})   # on -> off
    assert sent == [True, True, False]


def test_notify_users_uses_fixed_text_and_skips_system_users(agent, monkeypatch):
    calls = []
    monkeypatch.setattr(agent.glob, "glob", lambda p: ["/run/user/0/bus", "/run/user/%d/bus" % os.getuid()])
    monkeypatch.setattr(agent.subprocess, "run", lambda cmd, **k: calls.append(cmd))
    agent.notify_users(True)
    if os.getuid() >= 1000:
        assert len(calls) == 1 and calls[0][-1].startswith("Exam mode is ON") and "notify-send" in calls[0]
    else:
        assert calls == []


def test_self_update_installs_only_newer_script_from_the_panel(agent, tmp_path, monkeypatch):
    marker = tmp_path / "marker"
    script = tmp_path / "netpolicy.sh"
    monkeypatch.setattr(panel, "AGENT_SCRIPT", script)
    script.write_text(f'#!/bin/bash\nVERSION=99.0\n[ "$1" = _selfupdate ] && echo "$NETPOLICY_AGENT_TOKEN" > {marker}\nexit 0\n')
    agent.AFTER.clear()
    assert "updated 9.9 -> 99.0" in agent.run_step({"type": "update"})
    assert marker.read_text().strip() == agent.cfg["token"] and agent.AFTER == {"restart"}
    agent.AFTER.clear(); marker.unlink()
    script.write_text('#!/bin/bash\nVERSION=1.0\nexit 0\n')
    assert "already up to date" in agent.run_step({"type": "update"}) and not marker.exists() and not agent.AFTER
    script.write_text("<html>nope</html>")   # the panel has no version line: it answers 404
    with pytest.raises(OSError):
        agent.run_step({"type": "update"})
    script.write_text("VERSION=99.0\nno shebang\n")
    with pytest.raises(agent.StepError):
        agent.run_step({"type": "update"})
    script.write_text('#!/bin/bash\nVERSION=99.0\nif then\n')   # syntax error: never run
    with pytest.raises(agent.StepError):
        agent.run_step({"type": "update"})
    assert not marker.exists()


def test_inspector_lists_folder_read_only_and_refuses_escapes(work):
    a, me, g, base = work
    (base / "exam").mkdir(parents=True)
    (base / "exam" / "sub").mkdir()
    (base / "exam" / "a.txt").write_text("secret content")
    (base / "exam" / "out").symlink_to("/etc")
    r = a.inspect({"id": 7, "path": str(base / "exam")})
    assert r["id"] == 7 and "error" not in r
    ents = {e["name"]: e for e in r["entries"]}
    assert ents["sub"]["type"] == "dir" and ents["a.txt"]["type"] == "file" and ents["out"]["type"] == "link"
    assert r["entries"][0]["type"] == "dir" and "secret" not in json.dumps(r)   # folders first, never file content
    assert "error" in a.inspect({"id": 8, "path": str(base / "exam" / "out")})      # a planted symlink to /etc
    assert "error" in a.inspect({"id": 9, "path": "/etc"})
    assert "error" in a.inspect({"id": 10, "path": "/home/../etc"})
    assert any(e["name"] == "/tmp" for e in a.inspect({"id": 11, "path": "/"})["entries"])


def test_admin_account_is_not_deleted_from_the_panel(work):
    a = work[0]
    calls = []
    a.sh = lambda *cmd, stdin=None: calls.append(cmd)
    a.user_info = lambda n: type("U", (), {"pw_uid": 1000})()
    a.grp = type("G", (), {"getgrall": staticmethod(lambda: [type("X", (), {"gr_name": "sudo", "gr_mem": ["boss"]})()])})
    r = a.run_job(job([{"type": "user_del", "name": "boss"}]))
    assert not r["ok"] and "admin account" in r["log"] and not calls
    assert a.run_job(job([{"type": "user_del", "name": "pupil"}]))["ok"] and calls == [("userdel", "-r", "pupil")]


def test_software_steps(agent, monkeypatch):
    calls = []
    def fake_run(cmd, **kw):
        calls.append(list(cmd))
        class R: returncode = 0; stdout = "Remv python3 [1]\n" if "-s" in cmd and "evil" in cmd else "Remv vlc [1]\n"; stderr = ""
        return R()
    monkeypatch.setattr(agent.subprocess, "run", fake_run)
    assert "upgraded" in agent.run_step({"type": "apt_upgrade"})
    assert [c[1:] and c[0] for c in calls] == ["apt-get", "apt-get"] and "upgrade" in calls[-1]
    assert agent.run_step({"type": "pkg_install", "pkgs": ["vlc"]}) == "installed vlc"
    assert agent.run_step({"type": "pkg_remove", "pkgs": ["vlc"]}) == "removed vlc"
    with pytest.raises(agent.StepError):
        agent.run_step({"type": "pkg_remove", "pkgs": ["sudo"]})        # protected
    with pytest.raises(agent.StepError):
        agent.run_step({"type": "pkg_remove", "pkgs": ["evil"]})        # would drag python3 along
    with pytest.raises(agent.StepError):
        agent.run_step({"type": "pkg_install", "pkgs": ["-oAPT::x=1"]})
    n = len(calls)
    assert "skipped" in agent.run_step({"type": "apt_upgrade"}, undo=True) and len(calls) == n


def test_web_log_domains_only(agent, monkeypatch):
    out = ("Looking up RR for www.Example.com IN A.\nLooking up RR for example.com IN AAAA.\nLooking up RR for printer.local IN A.\n"
           "Looking up RR for localhost IN A.\nLooking up RR for 1.0.0.127.in-addr.arpa IN PTR.\n")
    notes = []
    class R: returncode = 0; stdout = out; stderr = ""
    monkeypatch.setattr(agent.subprocess, "run", lambda *a, **k: R())
    monkeypatch.setattr(agent, "notice", lambda *a: notes.append(a))
    agent.WEB_ON, agent.WEB_SEEN = False, {}
    assert agent.web_events(True) == [] and len(notes) == 1          # first round: notice, nothing logged yet
    ev = agent.web_events(True)
    assert [e["text"] for e in ev] == ["visited www.example.com", "visited example.com"]
    assert agent.web_events(True) == []                               # same domains are not repeated
    assert agent.web_events(False) == [] and agent.WEB_ON is False


def test_template_copies_enrol_themselves_with_own_rows(agent, teacher, monkeypatch):
    os.environ["NETPOLICY_TEMPLATE"] = "1"
    try:
        sys.argv = ["agent.py", "enroll", agent.cfg["url"], "313"]
        agent.enroll()
    finally:
        del os.environ["NETPOLICY_TEMPLATE"]
    tpl = json.loads(agent.CFG.read_text())
    assert tpl["token"] == "" and tpl["join"] == "enroll-key-123456"        # no identity yet, key only to enrol
    names = []
    for _ in range(3):                                                       # three copies of the same image, started at any time
        agent.CFG.write_text(json.dumps(tpl))
        cfg = agent.join_panel(json.loads(agent.CFG.read_text()), tries=1)
        assert cfg["token"] and "join" not in json.loads(agent.CFG.read_text())   # key is gone from the copy
        names.append(cfg["token"])
    assert len(set(names)) == 3
    with panel.db() as d:
        hosts = sorted(r["hostname"] for r in d.execute("SELECT hostname FROM machines"))
    assert len(hosts) == 4 and len(set(hosts)) == 4 and hosts[3].endswith("-4")   # the fixture machine plus three copies


def test_save_cfg_lifts_write_protection(agent, monkeypatch):
    calls, writes = [], []
    class Cfg:
        def write_text(self, d):
            writes.append(d)
            if len(writes) == 1:
                raise PermissionError("immutable")
        def __str__(self): return "/x/agent.json"
    monkeypatch.setattr(agent, "CFG", Cfg())
    monkeypatch.setattr(agent.subprocess, "run", lambda c, **k: calls.append(c))
    agent.save_cfg("http://x", "tok", "g")
    assert [c[:2] for c in calls] == [["chattr", "-i"], ["chattr", "+i"]] and len(writes) == 2
