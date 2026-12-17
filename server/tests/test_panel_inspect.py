"""Dashboard machine inspector: which listed paths can be opened, deleted or added to (same rules as app.py).

Runs the pure part of static/index.html (between /* pure:start */ and /* pure:end */) in node.
"""
import json, os, re, shutil, subprocess

import pytest

HTML = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "static", "index.html"), encoding="utf-8").read()
PURE = re.search(r"/\* pure:start.*?\*/(.*)/\* pure:end \*/", HTML, re.S).group(1)
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(not NODE, reason="node not installed")


def run(expr, tmp_path):
    h = tmp_path / "h.js"
    h.write_text(PURE + "\nconsole.log(JSON.stringify(" + expr + "));\n")
    p = subprocess.run([NODE, str(h)], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


def test_child_path_and_crumbs(tmp_path):
    got = run('[insChild("/", "/home"), insChild("/home", "alice"), insCrumbs("/"), insCrumbs("/home/a/b c")]', tmp_path)
    assert got == ["/home", "/home/alice", [["/", "/"]],
                   [["/", "/"], ["home", "/home"], ["a", "/home/a"], ["b c", "/home/a/b c"]]]


def test_open_delete_add_rules(tmp_path):
    paths = ["/", "/home", "/exam", "/home/alice", "/home/alice/x", "/exam/work", "/root", "/etc/passwd", "/exam/a$b", "/exam/../etc"]
    got = run(f'{json.dumps(paths)}.map(p => [insCanOpen(p), insCanDelete(p), insCanAdd(p)])', tmp_path)
    assert dict(zip(paths, got)) == {
        "/": [True, False, False], "/home": [True, False, True], "/exam": [True, False, True],
        "/home/alice": [True, False, True], "/home/alice/x": [True, True, True], "/exam/work": [True, True, True],
        "/root": [False, False, False], "/etc/passwd": [False, False, False], "/exam/a$b": [False, False, False],
        "/exam/../etc": [False, False, False],
    }


def test_delete_offers_skip_privileged_and_bad_names(tmp_path):
    got = run('[["sudo", "adm", "students", "Bad"].map(n => !stepErr({type: "group_del", name: n})),'
              ' ["alice", "Bob"].map(n => !stepErr({type: "user_del", name: n}))]', tmp_path)
    assert got == [[False, False, True, False], [True, False]]


def test_size_and_last_log_line(tmp_path):
    got = run('[[0, 512, 1024, 1536, 10 * 1024, 5 * 1024 ** 3].map(fmtSize), lastLine("a\\nb ok\\n\\n"), lastLine(null)]', tmp_path)
    assert got == [["0 B", "512 B", "1.0 KB", "1.5 KB", "10 KB", "5.0 GB"], "b ok", ""]
