#!/usr/bin/env bash
# Checks of netpolicy.sh / install.sh that need no root and change nothing on this machine.
set -uo pipefail
cd "$(dirname "$0")/.."
fail=0
ok()   { echo "ok   $*"; }
bad()  { echo "FAIL $*"; fail=1; }

bash -n netpolicy.sh && bash -n install.sh && ok "syntax" || bad "syntax"
command -v shellcheck >/dev/null && { shellcheck -S warning netpolicy.sh install.sh >/dev/null && ok shellcheck || bad shellcheck; }

# validate_settings: load just that function
eval "$(sed -n '/^validate_settings() {/,/^}/p' netpolicy.sh)"
die() { echo "$*" >&2; exit 1; }
check() { # expect-ok|expect-bad ALLOW_HOSTS STRICT PORT
    ALLOW_HOSTS=$2 STRICT=$3 PORT=$4 ALLOW_USERS="root _apt"
    if (validate_settings) >/dev/null 2>&1; then r=ok; else r=bad; fi
    [[ $r == "${1#expect-}" ]] && ok "validate [$2] [$3] [$4]" || bad "validate [$2] [$3] [$4]: got $r"
}
check expect-ok  "academy.lam.lu example.org" 0 8088
check expect-ok  "" 1 8088
check expect-bad '$(reboot)' 0 8088
check expect-bad 'a.lu; rm -rf /' 0 8088
check expect-bad 'a.lu`id`' 0 8088
check expect-bad 'a"b' 0 8088
check expect-bad "" 2 8088
check expect-bad "" 0 80x

# log(): kind handling and tab/newline cleaning, written to a temp events file
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
NAME=netpolicy; HIDDEN=$tmp; EVENTS=$tmp/events.tsv
eval "$(sed -n '/^log() {/,/^}/p' netpolicy.sh)"
log tamper $'wrong\tpassword\nsecond'
log "plain text"
[[ $(sed -n 1p "$EVENTS" | cut -f2,3) == $'tamper\twrong password second' ]] && ok "log tamper" || bad "log tamper"
[[ $(sed -n 2p "$EVENTS" | cut -f2,3) == $'info\tplain text' ]] && ok "log default kind" || bad "log default kind"

# install.sh: SERVER+KEY turns the call into connect
grep -q 'connect "$SERVER" "$KEY"' install.sh && ok "install.sh connect" || bad "install.sh connect"
# everything the agent unit and files need is write-protected
for f in AGENT_PY AGENT_JSON AGENT_UNIT; do grep -q "\$$f" <(sed -n '/^protected_files() {/,/^}/p' netpolicy.sh) && ok "protected $f" || bad "protected $f"; done
exit $fail
