"""Dashboard setup editor: the browser rules match validate_step, and the editor loses no step.

Runs the pure part of static/index.html (between /* pure:start */ and /* pure:end */) in node.
"""
import json, os, random, re, shutil, subprocess, sys, tempfile

os.environ.setdefault("ADMIN_PASSWORD", "teacher-pass")
os.environ.setdefault("ENROLL_KEY", "enroll-key-123456")
os.environ.setdefault("DB_PATH", os.path.join(tempfile.gettempdir(), f"examlock-editor-{os.getpid()}.db"))
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
import app as panel

HTML = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "static", "index.html"), encoding="utf-8").read()
SCRIPT = re.search(r"<script>(.*)</script>", HTML, re.S).group(1)
PURE = re.search(r"/\* pure:start.*?\*/(.*)/\* pure:end \*/", SCRIPT, re.S).group(1)
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(not NODE, reason="node not installed")

HARNESS = PURE + r"""
const cases = JSON.parse(require("fs").readFileSync(process.argv[2], "utf8"));
const out = { errs: cases.single.map(stepErr), trips: [] };
for (const arr of cases.arrays) {
  const loaded = JSON.parse(JSON.stringify(arr)).map(x => TYPES[x.type] ? mkStep(x.type, x) : x);
  const T = buildTree(loaded), seen = [];
  (function walk(n) { seen.push(...n.steps); for (const k of n.kids.values()) walk(k); })(T.root);
  seen.push(...T.users, ...T.groups, ...T.removes, ...T.finish, ...T.software, ...T.other);
  const exported = loaded.map(clean);
  // rename every top folder there and back: must give the same steps
  const before = JSON.stringify(exported);
  for (const r of ROOTS) for (const k of T.root.kids.get(r.slice(1)).kids.keys()) {
    movePath(loaded, r + "/" + k, r + "/zz-tmp-" + k); movePath(loaded, r + "/zz-tmp-" + k, r + "/" + k);
  }
  // a step the editor adds keeps a sorted setup sorted
  const sorted = sortSteps(exported);
  const insertOk = ["delete", "user_del", "apt_update", "apt_upgrade", "pkg_remove", "pkg_install", "group", "user", "dir", "file", "logout", "reboot"].every(t => {
    const a = sorted.slice(); a.splice(insertIndex(a, t), 0, { type: t });
    return a.every((s, j) => !j || RANK[a[j - 1].type] <= RANK[s.type]);
  });
  out.trips.push({ exported, covered: seen.sort((a, b) => a - b), moveBack: JSON.stringify(loaded.map(clean)) === before, insertOk });
}
console.log(JSON.stringify(out));
"""

NAMES = ["students", "student01", "_x", "a-b", "Bad", "1abc", "sudo", "docker", "", "x" * 33, "ok_2"]
PATHS = ["/exam/files", "/exam", "/exam/", "/exam//a", "/exam/./a", "/exam/../etc", "/etc/x", "/home/u1", "/home/u1/f",
         "/tmp/a b", "/exam/a ", "/exam/a /b", "/data/a@b+c", "/srv/a\tb", "relative", "/media/x/y.txt", "/examx/a", "/opt/" + "a" * 300]


def rand_step(r):
    t = r.choice(["dir", "file", "delete", "group", "group_del", "user", "user_del", "logout", "reboot",
                  "apt_update", "apt_upgrade", "pkg_install", "pkg_remove", "nope"])
    s = {"type": t}
    if t in ("dir", "file", "delete"):
        s["path"] = r.choice(PATHS + [None, 5])
    if t in ("dir", "file"):
        for k, opts in (("owner", NAMES + [None, 0, []]), ("group", NAMES + [None, {}]), ("mode", ["755", "1777", "75", "888", "", None, 755])):
            if r.random() < .6:
                s[k] = r.choice(opts)
        if t == "file" and r.random() < .7:
            s["content"] = r.choice(["", "hi\n", "a\0b", None, 3, "é" * 65536, "x" * 65537])
    if t in ("group", "group_del", "user", "user_del"):
        s["name"] = r.choice(NAMES + [None, 1])
    if t == "user":
        if r.random() < .6:
            s["password"] = r.choice(["", "pw", " pw ", "pw ", "a\nb", "x" * 129, None, 7])
        if r.random() < .6:
            s["groups"] = r.choice([[], ["students"], ["sudo"], ["Bad"], "students", ["a"] * 21, None])
    if t == "user_del" and r.random() < .5:
        s["remove_home"] = r.choice([True, False, 0])
    if t in ("pkg_install", "pkg_remove"):
        if r.random() < .8:
            s["via"] = r.choice(["apt", "snap", "", None, "brew", 5, [], "APT"])
        if r.random() < .9:
            s["pkgs"] = r.choice([["vlc"], ["vlc", "gimp"], ["g++", "libc6:i386", "python3.12"], [], ["VLC"], ["a"] * 20, ["a"] * 21,
                                  "vlc", ["-x"], ["vlc gimp"], [5], None, ["a" * 64], ["a" * 65], ["vlc\n"]])
    if t in ("logout", "reboot", "apt_update", "apt_upgrade") and r.random() < .3:
        s[r.choice(["path", "name", "x"])] = r.choice(["/exam/a", "students", 1])   # extra fields are dropped
    return s


def py_err(st):
    try:
        panel.validate_step(st, True)   # admin: the browser does not check who may change software
    except ValueError as e:
        return str(e)
    return None


def valid_array(r):
    pool = [s for s in (rand_step(r) for _ in range(400)) if py_err(s) is None]
    pool += [{"type": "dir", "path": "/exam/a"}, {"type": "file", "path": "/exam/a/b/c.txt", "content": "x"},
             {"type": "file", "path": "/exam/a/b/c.txt", "content": "again"}, {"type": "delete", "path": "/exam/a"}]
    arr = r.sample(pool, min(len(pool), r.randint(1, 30)))
    r.shuffle(arr)
    return arr


def server_view(steps):
    try:
        return panel.validate_steps(steps, True)
    except panel.HTTPException as e:      # e.g. "setup too large": both sides must fail the same way
        return e.detail


def run_node(cases, tmp_path):
    f = tmp_path / "cases.json"; f.write_text(json.dumps(cases))
    h = tmp_path / "harness.js"; h.write_text(HARNESS)
    p = subprocess.run([NODE, str(h), str(f)], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr[-2000:]
    return json.loads(p.stdout)


@needs_node
def test_browser_rules_match_server(tmp_path):
    r = random.Random(7)
    single = [rand_step(r) for _ in range(3000)] + [[], "x", None, {"type": "delete", "path": "/home/u1"}]
    got = run_node({"single": single, "arrays": []}, tmp_path)["errs"]
    for st, js in zip(single, got):
        assert js == py_err(st), st


@needs_node
def test_editor_round_trip_is_lossless(tmp_path):
    r = random.Random(11)
    arrays = [valid_array(r) for _ in range(150)]
    trips = run_node({"single": [], "arrays": arrays}, tmp_path)["trips"]
    for arr, t in zip(arrays, trips):
        assert server_view(t["exported"]) == server_view(arr)                       # same steps, same order
        assert t["covered"] == list(range(len(arr)))                                # every step shown exactly once
        assert t["moveBack"] and t["insertOk"]


@needs_node
def test_script_parses_and_builds_dom_safely(tmp_path):
    f = tmp_path / "panel.js"; f.write_text(SCRIPT)
    p = subprocess.run([NODE, "--check", str(f)], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write", HTML)
