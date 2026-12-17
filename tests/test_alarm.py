"""The alarm on the warning page lasts at least 10 s for every attempt level (both pages)."""
import pathlib, re, shutil, subprocess
import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
JS = r"""
const src = require('fs').readFileSync(process.argv.at(-1), 'utf8');
const m = src.match(/function playAlarm\(ctx, level\) \{[\s\S]*?\n  \}\n  window\.playAlarm/);
const stub = () => ({ connect() {}, start() {}, stop() {}, frequency: { setValueAtTime() {}, linearRampToValueAtTime() {}, value: 0 },
  gain: { setValueAtTime() {}, linearRampToValueAtTime() {}, value: 0 }, threshold: {}, ratio: {}, curve: null });
const ctx = { currentTime: 0, destination: {}, createDynamicsCompressor: stub, createGain: stub, createWaveShaper: stub, createOscillator: stub };
const play = new Function('return ' + m[0].replace(/\n  window\.playAlarm$/, ''))();
console.log([1, 2, 3, 9].map(l => play(ctx, l).toFixed(1)).join(' '));
"""


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
@pytest.mark.parametrize("path", ["netpolicy.sh", "windows/page/index.html"])
def test_alarm_lasts_at_least_ten_seconds(path):
    out = subprocess.run(["node", "-e", JS, str(ROOT / path)], capture_output=True, text=True, check=True).stdout.split()
    assert len(out) == 4 and all(10 <= float(x) < 14 for x in out), out
