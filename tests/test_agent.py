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
        for t in ("events", "machines", "groups"):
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
