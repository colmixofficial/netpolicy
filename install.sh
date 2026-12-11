#!/usr/bin/env bash
# One-line install / control from GitHub:
#
#   wget -qO- https://raw.githubusercontent.com/colmixofficial/netpolicy/main/install.sh | sudo bash
#   wget -qO- https://raw.githubusercontent.com/colmixofficial/netpolicy/main/install.sh | sudo STRICT=1 bash
#   wget -qO- https://raw.githubusercontent.com/colmixofficial/netpolicy/main/install.sh | sudo bash -s off
#
# Downloads netpolicy.sh to a temporary file and runs it (default: "on").
set -euo pipefail

RAW=${RAW:-https://raw.githubusercontent.com/colmixofficial/netpolicy/main}

[[ $EUID -eq 0 ]] || { echo "Run it with sudo." >&2; exit 1; }

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$RAW/netpolicy.sh" -o "$tmp"
else
    wget -qO "$tmp" "$RAW/netpolicy.sh"
fi
head -n 1 "$tmp" | grep -q '^#!/usr/bin/env bash' || { echo "Download failed." >&2; exit 1; }

# Passwords are typed on the terminal, not read from the pipe
if { : </dev/tty; } 2>/dev/null; then
    bash "$tmp" "${1:-on}" </dev/tty
else
    bash "$tmp" "${1:-on}"
fi
