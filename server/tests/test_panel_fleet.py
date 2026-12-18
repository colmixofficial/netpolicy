"""Dashboard fleet view: filter, sort, tab status and summary helpers.

Runs the pure part of static/index.html (between /* fleet:start */ and /* fleet:end */) in node.
"""
import json, os, re, shutil, subprocess

import pytest

HTML = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "static", "index.html"), encoding="utf-8").read()
FLEET = re.search(r"/\* fleet:start.*?\*/(.*?)/\* fleet:end \*/", HTML, re.S).group(1)
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(not NODE, reason="node not installed")


def M(id, **kw):
    m = {"id": id, "hostname": "host-%d" % id, "label": "", "online": True, "state": "off", "users": "", "attempts": 0, "tamper": False, "last_seen": 1000}
    m.update(kw)
    return m


def run(expr, tmp_path):
    h = tmp_path / "h.js"
    h.write_text(FLEET + "\nconsole.log(JSON.stringify(" + expr + "));\n")
    p = subprocess.run([NODE, str(h)], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


MS = [M(1, label="PC 01", users="alice"), M(2, online=False), M(3, state="on", attempts=2),
      M(4, state="on", tamper=True), M(5, hostname="vboxuser-VirtualBox-long", users="Bob")]


def test_filters_and_search(tmp_path):
    ms = json.dumps(MS)
    got = run("{" + ",".join(
        f'"{f}|{q}": {ms}.filter(m => matchFilter(m, {json.dumps(q)}, "{f}")).map(m => m.id)'
        for f, q in [("all", ""), ("offline", ""), ("locked", ""), ("open", ""), ("attention", ""),
                     ("all", "pc 0"), ("all", "HOST-2"), ("all", "bob"), ("all", "vboxuser"), ("locked", "host-4"), ("open", "nothing")]) + "}", tmp_path)
    assert got == {
        "all|": [1, 2, 3, 4, 5], "offline|": [2], "locked|": [3, 4], "open|": [1, 5], "attention|": [3, 4],
        "all|pc 0": [1], "all|HOST-2": [2], "all|bob": [5], "all|vboxuser": [5], "locked|host-4": [4], "open|nothing": [],
    }


def test_clone_filter_combines_with_search(tmp_path):
    ms = json.dumps([M(1, clone=True, label="pc-2"), M(2), M(3, clone=True, state="on")])
    got = run("[" + ",".join(f'{ms}.filter(m => matchFilter(m, {json.dumps(q)}, "{f}")).map(m => m.id)'
                             for f, q in [("clone", ""), ("clone", "pc-2"), ("all", "")]) + "]", tmp_path)
    assert got == [[1, 3], [1], [1, 2, 3]]


def test_needs_update_only_for_linux_with_other_version(tmp_path):
    ms = json.dumps([M(1, version="2.3"), M(2, version="2.2"), M(3, version=""), M(4, version="win-2.1", os="windows"),
                     M(5, version="win-2.1")])
    got = run(f'[{ms}.filter(m => needsUpdate(m, "2.3")).map(m => m.id), {ms}.filter(m => needsUpdate(m, "")).map(m => m.id)]', tmp_path)
    assert got == [[2, 3], []]


def test_update_filter_combines_with_search(tmp_path):
    ms = json.dumps([M(1, version="2.1", label="pc-a"), M(2, version="2.4"), M(3, version="win-2.1", os="windows"), M(4, version="2.3")])
    got = run("[" + ",".join(f'{ms}.filter(m => matchFilter(m, {json.dumps(q)}, "update", {json.dumps(v)})).map(m => m.id)'
                             for q, v in [("", "2.4"), ("pc-a", "2.4"), ("", "")]) + "]", tmp_path)
    assert got == [[1, 4], [1], []]


def test_sort_puts_trouble_first_and_keeps_order(tmp_path):
    assert run(f"sortMachines({json.dumps(MS)}).map(m => m.id)", tmp_path) == [4, 3, 2, 1, 5]


def test_group_names_and_connect_commands(tmp_path):
    got = run("[" + ",".join([
        '["313", "Saal 1", "a.b_c-d", "x".repeat(40)].map(groupOk)',
        '["", "all", "ALL", "..", " . ", "x".repeat(41), "a\'b", "a;b", "a$b"].map(groupOk)',
        'connectCmds("https://h", "K", "Saal 1")',
        'connectCmds("https://h", "K", "313").linux',
    ]) + "]", tmp_path)
    assert got[0] == [True] * 4 and got[1] == [False] * 9
    assert got[2] == {"linux": "sudo SERVER=https://h KEY=K GROUP='Saal 1' bash -c \"$(wget -qO- https://raw.githubusercontent.com/colmixofficial/netpolicy/main/install.sh)\"",
                      "template": "sudo SERVER=https://h KEY=K GROUP='Saal 1' TEMPLATE=1 bash -c \"$(wget -qO- https://raw.githubusercontent.com/colmixofficial/netpolicy/main/install.sh)\"",
                      "win": "set SERVER=https://h\nset KEY=K\nset GROUP=Saal 1"}
    assert " GROUP=313 bash" in got[3]


def test_windows_download_links_encode_group(tmp_path):
    assert run('winDownloads("Saal 1.b")', tmp_path) == {
        "zip": "/api/ExamLock-windows.zip?group=Saal%201.b", "cmd": "/api/Start-ExamLock.cmd?group=Saal%201.b"}


def test_tab_dot_summary_names(tmp_path):
    ok = [M(1), M(2)]
    got = run("[" + ",".join([
        "groupDot({machines: [], lock: true})",
        f"groupDot({{machines: {json.dumps(ok)}, lock: false}})",
        f"groupDot({{machines: {json.dumps(ok)}, lock: true}})",
        f"groupDot({{machines: {json.dumps(ok + [M(9, online=False)])}, lock: true}})",
        f"groupDot({{machines: {json.dumps(ok + [M(9, attempts=1)])}, lock: false}})",
        f"tally({json.dumps(MS)})",
        f"{json.dumps(MS)}.map(dispName)",
        f'[seenAgo({{online: true}}, 5), seenAgo({{online: false, last_seen: 0}}, 5), seenAgo({{online: false, last_seen: 100}}, 130),'
        f' seenAgo({{online: false, last_seen: 100}}, 100 + 600), seenAgo({{online: false, last_seen: 100}}, 100 + 7300), seenAgo({{online: false, last_seen: 100}}, 100 + 3 * 86400)]',
    ]) + "]", tmp_path)
    assert got[:5] == ["empty", "open", "locked", "attn", "attn"]
    assert got[5] == {"offline": 1, "tamper": 1, "attempts": 2}
    assert got[6] == ["PC 01", "host-2", "host-3", "host-4", "vboxuser-VirtualBox-long"]
    assert got[7] == ["now", "never", "<1 min ago", "10 min ago", "2 h ago", "3 d ago"]


def test_web_log_mirrors_app_log():
    # web events: own tag, legend entry, feed switch (off by default) and group toggle posting "weblog"
    assert 'app: "APP", web: "WEB" }' in HTML
    assert '<span class="k-web">web</span>' in HTML and 'id="feedWeb"' in HTML
    assert "let feedWeb = false;" in HTML and '(feedWeb || !li.classList.contains("k-web"))' in HTML
    assert "{ weblog: wlb.checked }" in HTML and "c.wlb.checked = !!g.weblog;" in HTML
    assert "innerHTML" not in HTML
