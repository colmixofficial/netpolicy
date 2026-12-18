#!/usr/bin/env bash
# =============================================================================
#  netpolicy.sh  (exam lock)
#
#  Blocks web browsing (HTTP port 80 and HTTPS port 443) for normal users
#  during an exam. Every website a student opens, http or https, shows a
#  pixel-art "Do not try to cheat" page with an alarm sound that gets louder
#  with each attempt. The browser itself opens normally: the trap goes off at
#  the first search or website, and the page shows what they searched for.
#
#  For https sites each machine creates its own small root certificate
#  (only valid on that machine, key root-only) that the browsers trust, so the
#  warning page can answer under any https address. "off" removes the trust again.
#
#  apt keeps working: "sudo apt update / sudo apt install ..." still download,
#  because apt downloads as root or as the system user _apt, which are allowed.
#
#  Usage:   sudo ./netpolicy.sh on       turn the lock on (stays on after reboot)
#           sudo ./netpolicy.sh off      turn it off (asks for the password)
#           sudo ./netpolicy.sh status   show state, blocked attempts, tampering
#           sudo ./netpolicy.sh passwd   change the unlock password
#           sudo ./netpolicy.sh connect URL KEY [GROUP]   let a control panel switch the lock
#           sudo ./netpolicy.sh disconnect                 go back to local mode (asks for the password)
#           sudo ./netpolicy.sh menu     small menu: status, PC name shown in the panel
#           sudo ./netpolicy.sh name [TEXT | --clear]      show or set the PC name shown in the panel
#           TEMPLATE=1 with connect: prepare a VM for cloning, each copy enrols itself on first boot
#           (connect asks for the PC name; PCNAME="Saal PC 1" answers it in advance)
#
#  After the first "on" the command is installed as:  sudo netpolicy on|off|status|passwd
#
#  Options (put them after sudo):
#           sudo STRICT=1 ./netpolicy.sh on
#               also blocks every other outgoing port for students
#               (DNS and the local network 10.x / 172.16-31.x / 192.168.x stay open)
#           sudo ALLOW_HOSTS="academy.lam.lu example.org" ./netpolicy.sh on
#               sites students may still open (resolved to IPs when the lock starts)
#
#  Where things go:
#    /var/lib/.netpolicy/        hidden folder, root only (settings, password hash, page)
#    /usr/local/sbin/netpolicy   the command
#    netpolicy.service           the lock + warning page, "systemctl stop" is refused
#    netpolicy-guard.timer       repairs the lock every 15 s if someone tampered with it
#    netpolicy-agent.service     only when connected to a panel: polls it every 5 s, sends the
#                                attempts, switches the lock on/off as the panel says
#
#  Someone with full root rights can still get around this with enough effort.
#  It stops the quick tricks, it is not a replacement for a network-level block.
#
#  Works on Ubuntu 22.04 / 24.04 and Linux Mint 21 / 22 (iptables or iptables-nft).
# =============================================================================
set -euo pipefail

NAME=netpolicy
CHAIN=NETPOLICY
HIDDEN=/var/lib/.$NAME
WWW=$HIDDEN/www
CONF=$HIDDEN/config
PASS=$HIDDEN/pass
RUN=/run/$NAME
BIN=/usr/local/sbin/$NAME
UNIT=/etc/systemd/system/$NAME.service
GUARD_SVC=/etc/systemd/system/$NAME-guard.service
GUARD_TIMER=/etc/systemd/system/$NAME-guard.timer
FF_DIR=/etc/firefox/policies
FF_POLICY=$FF_DIR/policies.json
FF_BACKUP=$FF_POLICY.$NAME-backup
FF_CA=$FF_DIR/$NAME-ca.crt
SYS_CA=/usr/local/share/ca-certificates/$NAME-exam-lock.crt
CA_KEY=$HIDDEN/ca.key
CA_CRT=$HIDDEN/ca.crt
LEAF_KEY=$HIDDEN/leaf.key
AGENT_UNIT=/etc/systemd/system/$NAME-agent.service
AGENT_PY=$HIDDEN/agent.py
AGENT_JSON=$HIDDEN/agent.json
NAME_FILE=$HIDDEN/pcname                  # PC name shown in the panel, set with: sudo netpolicy name
AGENT_OFFSETS=$HIDDEN/agent-offsets.json
EVENTS=$HIDDEN/events.tsv                 # events of this script (epoch<TAB>kind<TAB>text)
VERSION=2.9
CHROME_DIRS="/etc/opt/chrome/policies/managed /etc/chromium/policies/managed /etc/chromium-browser/policies/managed"

# Settings saved by "on", read again when the lock restarts (for example after a reboot)
# shellcheck disable=SC1090
case "${1:-}" in
    _prestart|_rules-down|_guard|status) if [[ -f $CONF ]]; then source "$CONF"; fi ;;
esac

PORT=${PORT:-8088}                        # local port of the warning page (https: PORT+1)
TLS_PORT=$((PORT + 1))
ALLOW_USERS=${ALLOW_USERS:-"root _apt"}   # accounts that keep internet access
ALLOW_HOSTS=${ALLOW_HOSTS:-""}            # sites students may still reach
STRICT=${STRICT:-0}                       # 1 = block all other outgoing ports too
MARKER="$NAME-ca.crt"                     # how our browser policy files are recognised

die()  { echo "Error: $*" >&2; exit 1; }
ipt()  { iptables -w "$@"; }
ip6()  { ip6tables -w "$@"; }
have_v6() { command -v ip6tables >/dev/null 2>&1 && ip6tables -w -L OUTPUT -n >/dev/null 2>&1; }
# log [attempt|tamper|state|info] text  -> syslog, and the events file the panel agent sends on
log() {
    local kind=info
    case "${1:-}" in attempt|tamper|state|info) kind=$1; shift ;; esac
    logger -t "$NAME" "$*" 2>/dev/null || true
    if [[ -d $HIDDEN ]]; then
        local text=${*//[$'\t\n\r']/ }
        ( umask 077; printf '%s\t%s\t%s\n' "$(date +%s)" "$kind" "${text:0:300}" >> "$EVENTS" ) 2>/dev/null || true
    fi
}

# These values are written to $CONF, which root sources: only plain characters allowed
validate_settings() {
    [[ $ALLOW_HOSTS =~ ^[A-Za-z0-9.\ -]*$ ]] || die "ALLOW_HOSTS may only contain letters, digits, dots, dashes and spaces"
    [[ $STRICT == 0 || $STRICT == 1 ]]         || die "STRICT must be 0 or 1"
    [[ $PORT =~ ^[0-9]+$ ]]                    || die "PORT must be a number"
    [[ $ALLOW_USERS =~ ^[A-Za-z0-9._\ -]*$ ]]  || die "ALLOW_USERS has invalid characters"
}

existing_users() {
    local u
    for u in $ALLOW_USERS; do id -u "$u" >/dev/null 2>&1 && echo "$u"; done
    return 0
}

# resolve 4|6 host...  ->  one IP per line
resolve() {
    local fam=$1 h; shift
    for h in "$@"; do getent "ahostsv$fam" "$h" 2>/dev/null | awk '{print $1}'; done | sort -u
}

# -----------------------------------------------------------------------------
#  Password (PBKDF2-SHA256 hash, the password itself is never stored)
# -----------------------------------------------------------------------------
read_secret() {   # prompt, print what was typed (uses the terminal even when piped)
    local p=""
    if [[ ! -t 0 ]] && { : </dev/tty; } 2>/dev/null; then
        IFS= read -rs -p "$1" p </dev/tty || true
    else
        IFS= read -rs -p "$1" p || true
    fi
    echo >&2
    printf '%s' "$p"
}

hash_password() { # password on stdin -> hash line on stdout
    python3 -c 'import base64, hashlib, os, sys
pw = sys.stdin.buffer.read(); salt = os.urandom(16); n = 300000
h = hashlib.pbkdf2_hmac("sha256", pw, salt, n)
print("pbkdf2-sha256$%d$%s$%s" % (n, base64.b64encode(salt).decode(), base64.b64encode(h).decode()))'
}

check_password() { # password on stdin, exit 0 if it matches $PASS
    python3 -c 'import base64, hashlib, hmac, sys
_, n, salt, h = open(sys.argv[1]).read().strip().split("$")
d = hashlib.pbkdf2_hmac("sha256", sys.stdin.buffer.read(), base64.b64decode(salt), int(n))
sys.exit(0 if hmac.compare_digest(d, base64.b64decode(h)) else 1)' "$PASS"
}

set_password() {
    local a b
    for _ in 1 2 3; do
        a=$(read_secret "Choose an unlock password: ")
        if [[ ${#a} -lt 6 ]]; then echo "Use at least 6 characters." >&2; continue; fi
        b=$(read_secret "Repeat the password: ")
        if [[ $a == "$b" ]]; then
            make_hidden
            unprotect "$PASS"
            ( umask 077; printf '%s' "$a" | hash_password > "$PASS" )
            chmod 600 "$PASS"
            protect "$PASS"
            echo "Password saved."
            return 0
        fi
        echo "The passwords do not match, try again." >&2
    done
    die "no password set"
}

verify_password() {
    [[ -f $PASS ]] || return 0
    local pw
    for _ in 1 2 3; do
        pw=$(read_secret "Password: ")
        if printf '%s' "$pw" | check_password; then return 0; fi
        echo "Wrong password." >&2
        log tamper "wrong unlock password (user: ${SUDO_USER:-root})"
        sleep 2
    done
    die "3 wrong passwords, the lock stays on"
}

# -----------------------------------------------------------------------------
#  Hidden folder + write protection (chattr +i: even root cannot change or
#  delete the files until the flag is removed)
# -----------------------------------------------------------------------------
make_hidden() {
    mkdir -p "$WWW"
    chown root:root "$HIDDEN" "$WWW"
    chmod 700 "$HIDDEN"
}

# Local root certificate for this machine only (created once, key root-only)
make_ca() {
    [[ -f $CA_KEY && -f $CA_CRT && -f $LEAF_KEY ]] && return 0
    unprotect "$CA_KEY" "$CA_CRT" "$LEAF_KEY"
    ( umask 077
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
          -keyout "$CA_KEY" -out "$CA_CRT" -days 3650 \
          -subj "/CN=Exam lock CA ($(hostname))" \
          -addext "basicConstraints=critical,CA:TRUE" \
          -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$LEAF_KEY" 2>/dev/null )
    chmod 600 "$CA_KEY" "$LEAF_KEY"
    chmod 644 "$CA_CRT"
}

protected_files() {
    local d
    echo "$BIN $CONF $PASS $UNIT $GUARD_SVC $GUARD_TIMER $WWW/server.py $WWW/index.html $FF_POLICY"
    echo "$CA_KEY $CA_CRT $LEAF_KEY $FF_CA $SYS_CA $AGENT_PY $AGENT_JSON $AGENT_UNIT"
    for d in $CHROME_DIRS; do echo "$d/$NAME.json"; done
}
protect()   { local f; for f in "$@"; do [[ -f $f ]] && chattr +i "$f" 2>/dev/null; done; return 0; }
unprotect() { local f; for f in "$@"; do [[ -f $f ]] && chattr -i "$f" 2>/dev/null; done; return 0; }
# shellcheck disable=SC2046
protect_all()   { protect   $(protected_files); }
# shellcheck disable=SC2046
unprotect_all() { unprotect $(protected_files); }

# -----------------------------------------------------------------------------
#  Firewall rules
# -----------------------------------------------------------------------------
rules_down() {
    while ipt -t nat -D OUTPUT -p tcp -m multiport --dports 80,443 -j $CHAIN 2>/dev/null; do :; done
    while ipt -t nat -D OUTPUT -p tcp --dport 80 -j $CHAIN 2>/dev/null; do :; done
    ipt -t nat -F $CHAIN 2>/dev/null || true
    ipt -t nat -X $CHAIN 2>/dev/null || true
    while ipt -D OUTPUT -j $CHAIN 2>/dev/null; do :; done
    ipt -F $CHAIN 2>/dev/null || true
    ipt -X $CHAIN 2>/dev/null || true
    if have_v6; then
        while ip6 -D OUTPUT -j $CHAIN 2>/dev/null; do :; done
        ip6 -F $CHAIN 2>/dev/null || true
        ip6 -X $CHAIN 2>/dev/null || true
    fi
}

rules_up() {
    rules_down
    local users v4 v6 u a net
    users=$(existing_users)
    # shellcheck disable=SC2086
    v4=$(resolve 4 $ALLOW_HOSTS | grep -v ':' || true)
    # shellcheck disable=SC2086
    v6=$(resolve 6 $ALLOW_HOSTS | grep ':' | grep -vi '^::ffff:' || true)

    # IPv4, ports 80 + 443: send students to the local warning page
    ipt -t nat -N $CHAIN
    for u in $users; do ipt -t nat -A $CHAIN -m owner --uid-owner "$u" -j RETURN; done
    for a in $v4;    do ipt -t nat -A $CHAIN -d "$a" -j RETURN; done
    ipt -t nat -A $CHAIN -p tcp --dport 80  -j REDIRECT --to-ports "$PORT"
    ipt -t nat -A $CHAIN -p tcp --dport 443 -j REDIRECT --to-ports "$TLS_PORT"
    ipt -t nat -I OUTPUT -p tcp -m multiport --dports 80,443 -j $CHAIN

    # IPv4 filter: QUIC (udp 443) refused, the browser then uses tcp and lands on the page
    ipt -N $CHAIN
    ipt -A $CHAIN -o lo -j RETURN
    for u in $users; do ipt -A $CHAIN -m owner --uid-owner "$u" -j RETURN; done
    for a in $v4;    do ipt -A $CHAIN -d "$a" -j RETURN; done
    ipt -A $CHAIN -p tcp --dport 443 -j REJECT --reject-with tcp-reset
    ipt -A $CHAIN -p udp --dport 443 -j REJECT
    if [[ $STRICT == 1 ]]; then
        ipt -A $CHAIN -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
        ipt -A $CHAIN -p udp --dport 53 -j RETURN
        ipt -A $CHAIN -p tcp --dport 53 -j RETURN
        for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; do ipt -A $CHAIN -d $net -j RETURN; done
        ipt -A $CHAIN -p tcp -j REJECT --reject-with tcp-reset
        ipt -A $CHAIN -j REJECT
    fi
    ipt -I OUTPUT -j $CHAIN

    # IPv6: refuse web ports, the browser then retries over IPv4 and lands on the page
    if have_v6; then
        ip6 -N $CHAIN
        ip6 -A $CHAIN -o lo -j RETURN
        for u in $users; do ip6 -A $CHAIN -m owner --uid-owner "$u" -j RETURN; done
        for a in $v6;    do ip6 -A $CHAIN -d "$a" -j RETURN; done
        ip6 -A $CHAIN -p tcp -m multiport --dports 80,443 -j REJECT --reject-with tcp-reset
        ip6 -A $CHAIN -p udp --dport 443 -j REJECT
        if [[ $STRICT == 1 ]]; then
            ip6 -A $CHAIN -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
            ip6 -A $CHAIN -p udp --dport 53 -j RETURN
            ip6 -A $CHAIN -p tcp --dport 53 -j RETURN
            for net in fc00::/7 fe80::/10; do ip6 -A $CHAIN -d $net -j RETURN; done
            ip6 -A $CHAIN -p tcp -j REJECT --reject-with tcp-reset
            ip6 -A $CHAIN -j REJECT
        fi
        ip6 -I OUTPUT -j $CHAIN
    fi
}

rules_intact() {
    [[ $(iptables -w -S OUTPUT | sed -n 2p) == "-A OUTPUT -j $CHAIN" ]] || return 1
    [[ $(iptables -w -t nat -S OUTPUT | sed -n 2p) == "-A OUTPUT -p tcp -m multiport --dports 80,443 -j $CHAIN" ]] || return 1
    iptables -w -t nat -S $CHAIN 2>/dev/null | grep -q REDIRECT || return 1
    iptables -w -S $CHAIN 2>/dev/null | grep -q REJECT || return 1
    if have_v6; then
        [[ $(ip6tables -w -S OUTPUT | sed -n 2p) == "-A OUTPUT -j $CHAIN" ]] || return 1
        ip6tables -w -S $CHAIN 2>/dev/null | grep -q REJECT || return 1
    fi
    return 0
}

# Runs as ExecStartPre: copy the page where the unprivileged web server can read it
prestart() {
    mkdir -p "$RUN"
    chmod 700 "$RUN"
    install -m 644 "$WWW/server.py" "$WWW/index.html" "$CA_CRT" "$RUN/"
    install -m 600 "$CA_KEY" "$LEAF_KEY" "$RUN/"
    # the web server runs as an unprivileged systemd user that owns $RUN
    chown --reference="$RUN" "$RUN/ca.key" "$RUN/leaf.key"
    rules_up
}

# -----------------------------------------------------------------------------
#  Guard: runs every 15 s and repairs the lock if someone tampered with it
# -----------------------------------------------------------------------------
guard() {
    if ! systemctl is-active --quiet "$NAME"; then
        log tamper "guard: lock service was stopped, starting it again"
        systemctl start "$NAME" || true
    fi
    if [[ -f $AGENT_JSON ]] && ! systemctl is-active --quiet "$NAME-agent"; then
        log tamper "guard: panel agent was stopped, starting it again"
        systemctl start "$NAME-agent" || true
    fi
    if ! rules_intact; then
        log tamper "guard: firewall rules were changed, restoring them"
        rules_up
    fi
    if ! grep -qs "$MARKER" "$FF_POLICY"; then
        log tamper "guard: browser policy was removed, restoring it"
        unprotect_all
        browsers_on
        protect_all
    fi
}

# -----------------------------------------------------------------------------
#  Browser start page (Firefox + Chrome/Chromium policies)
# -----------------------------------------------------------------------------
browsers_on() {
    mkdir -p "$FF_DIR" "$(dirname "$SYS_CA")"
    install -m 644 "$CA_CRT" "$FF_CA"
    install -m 644 "$CA_CRT" "$SYS_CA"
    command -v update-ca-certificates >/dev/null && update-ca-certificates >/dev/null 2>&1 || true
    local ca_der; ca_der=$(openssl x509 -in "$CA_CRT" -outform DER | base64 -w0)
    if [[ -f $FF_POLICY && ! -f $FF_BACKUP ]] && ! grep -q "$MARKER" "$FF_POLICY"; then
        mv "$FF_POLICY" "$FF_BACKUP"          # keep the school's own policy
    fi
    cat > "$FF_POLICY" <<EOF
{
  "policies": {
    "OverrideFirstRunPage": "",
    "OverridePostUpdatePage": "",
    "HttpsOnlyMode": "disallowed",
    "DNSOverHTTPS": { "Enabled": false, "Locked": true },
    "CaptivePortal": false,
    "DisableTelemetry": true,
    "Permissions": { "Autoplay": { "Default": "allow-audio-video", "Locked": true } },
    "Certificates": { "Install": ["$FF_CA"], "ImportEnterpriseRoots": true }
  }
}
EOF
    local d
    for d in $CHROME_DIRS; do
        mkdir -p "$d"
        cat > "$d/$NAME.json" <<EOF
{
  "PromotionalTabsEnabled": false,
  "HttpsOnlyMode": "disallowed",
  "HttpsUpgradesEnabled": false,
  "DnsOverHttpsMode": "off",
  "AutoplayAllowed": true,
  "CACertificates": ["$ca_der"],
  "EncryptedClientHelloEnabled": false,
  "QuicAllowed": false
}
EOF
    done
}

browsers_off() {
    if [[ -f $FF_BACKUP ]]; then
        mv -f "$FF_BACKUP" "$FF_POLICY"
    elif [[ -f $FF_POLICY ]] && grep -q "$MARKER" "$FF_POLICY"; then
        rm -f "$FF_POLICY"
    fi
    local d
    for d in $CHROME_DIRS; do rm -f "$d/$NAME.json"; done
    rm -f "$FF_CA" "$SYS_CA"
    command -v update-ca-certificates >/dev/null && update-ca-certificates --fresh >/dev/null 2>&1 || true
}

# -----------------------------------------------------------------------------
#  Warning page + tiny web server
# -----------------------------------------------------------------------------
write_server() {
    cat > "$WWW/server.py" <<'PYEOF'
#!/usr/bin/env python3
"""Answers every HTTP and HTTPS request with the warning page and counts the attempts.

HTTPS: for each site name a certificate is made on the fly, signed by this
machine's own exam-lock root certificate (which the browsers trust while the
lock is on).
"""
import html, http.server, ipaddress, pathlib, re, secrets, socketserver, ssl, subprocess, sys, threading, time, urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8088
TLS_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else PORT + 1
PAGE = (HERE / "index.html").read_text(encoding="utf-8")
QUIET = ("detectportal.firefox.com", "connectivity-check", "connectivitycheck", "nmcheck.gnome.org")
# pages browsers open by themselves on first start: shown, but no alarm
QUIET_PAGES = ("www.mozilla.org/privacy/firefox", "www.mozilla.org/firefox/", "www.google.com/chrome/")
SEARCH_KEYS = ("q", "p", "query", "text", "search", "wd")

def search_term(path):
    """The search words, if the address is a search (Google, Bing, DuckDuckGo, ...)."""
    query = urllib.parse.urlsplit(path).query
    params = urllib.parse.parse_qs(query)
    for key in SEARCH_KEYS:
        if params.get(key) and params[key][0].strip():
            return params[key][0].strip()[:120]
    return ""
CERTS = HERE / "certs"
CERTS.mkdir(exist_ok=True)
NAME_OK = re.compile(r"^[a-z0-9_.-]{1,253}$")

count_lock = threading.Lock()
attempts = 0

# ---- certificates -------------------------------------------------------------
ctx_lock = threading.Lock()
contexts = {}

def context_for(name):
    name = (name or "localhost").lower().rstrip(".")
    if not NAME_OK.match(name):
        name = "localhost"
    with ctx_lock:
        if name in contexts:
            return contexts[name]
        crt = CERTS / (name + ".pem")
        if not crt.exists():
            try:
                ipaddress.ip_address(name)
                san = "IP:" + name
            except ValueError:
                san = "DNS:" + name
            subprocess.run(
                ["openssl", "req", "-x509", "-new", "-key", str(HERE / "leaf.key"),
                 "-CA", str(HERE / "ca.crt"), "-CAkey", str(HERE / "ca.key"),
                 "-subj", "/CN=" + name[:64], "-days", "397",
                 "-set_serial", str(secrets.randbits(62)),
                 "-addext", "subjectAltName=" + san,
                 "-addext", "basicConstraints=critical,CA:FALSE",
                 "-addext", "extendedKeyUsage=serverAuth",
                 "-addext", "keyUsage=critical,digitalSignature",
                 "-out", str(crt)],
                check=True, capture_output=True, timeout=15)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.set_alpn_protocols(["http/1.1"])
        ctx.load_cert_chain(str(crt), str(HERE / "leaf.key"))
        contexts[name] = ctx
        return ctx

def pick_certificate(sslsock, server_name, base):
    try:
        sslsock.context = context_for(server_name)
    except Exception:
        return ssl.ALERT_DESCRIPTION_INTERNAL_ERROR
    return None

BASE = context_for("localhost")
BASE.sni_callback = pick_certificate

# ---- web page -----------------------------------------------------------------
class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "netpolicy"
    sys_version = ""

    def _reply(self, with_body=True):
        global attempts
        if self.path == "/favicon.ico":
            self.send_response(204); self.end_headers(); return
        host = self.headers.get("Host", "")
        own = host.startswith(("127.0.0.1", "localhost"))
        quiet = any(q in host for q in QUIET) or (host + self.path).startswith(QUIET_PAGES)
        page_view = with_body and "text/html" in self.headers.get("Accept", "")
        n = 0
        if page_view and not own and not quiet:
            with count_lock:
                attempts += 1
                n = attempts
        url = self.server.scheme + "://" + host + self.path
        tried = "" if own else html.escape(url[:200])
        searched = "" if own else html.escape(search_term(self.path))
        data = (PAGE.replace("{{TRIED}}", tried).replace("{{SEARCH}}", searched)
                    .replace("{{COUNT}}", str(n)).encode("utf-8"))
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if with_body:
            self.wfile.write(data)
        if n:
            what = f"searched \"{search_term(self.path)}\" on {host}" if search_term(self.path) else url
            print(f"blocked #{n}: {what}"[:250], flush=True)
            # this server cannot reach the panel (lock firewall): the root agent sends the file on
            try:
                with count_lock, open(HERE / "events.tsv", "a", encoding="utf-8") as f:
                    f.write("%d\tattempt\t%s\n" % (time.time(), re.sub(r"[\t\r\n]+", " ", what)[:300]))
            except OSError:
                pass

    def do_GET(self):  self._reply()
    def do_POST(self): self._reply()
    def do_HEAD(self): self._reply(False)
    def log_message(self, *args): pass

class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    scheme = "http"

class TLSServer(Server):
    scheme = "https"

    def finish_request(self, request, client_address):
        request.settimeout(15)
        try:
            tls = BASE.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):
            return
        try:
            self.RequestHandlerClass(tls, client_address, self)
        except (ssl.SSLError, OSError):
            pass
        finally:
            try:
                tls.close()
            except OSError:
                pass

tls_server = TLSServer(("127.0.0.1", TLS_PORT), Handler)
threading.Thread(target=tls_server.serve_forever, daemon=True).start()
Server(("127.0.0.1", PORT), Handler).serve_forever()
PYEOF
}

write_page() {
    cat > "$WWW/index.html" <<'HTMLEOF'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exam mode</title>
<style>
  :root { --yellow:#ffd60a; --red:#ff1f1f; --cyan:#4cc9f0; --ink:#f4f1ff; }
  * { box-sizing:border-box; margin:0; padding:0; }
  html, body { height:100%; }
  body {
    background:#1a0b3b; color:var(--ink); overflow:hidden;
    font-family:"DejaVu Sans Mono","Liberation Mono","Courier New",monospace;
    display:flex; flex-direction:column; align-items:center; justify-content:center;
    text-align:center; image-rendering:pixelated;
  }
  body.alarm { animation:redflash .25s steps(1) 10; }
  @keyframes redflash { 50% { background:#5a0b0b; } }
  main.shake { animation:shake .12s steps(2) 14; }
  @keyframes shake { 0% { transform:translate(-6px, 2px); } 100% { transform:translate(6px, -2px); } }
  main { display:flex; flex-direction:column; align-items:center; }
  #stars { position:fixed; inset:0; width:100%; height:100%; z-index:-2; image-rendering:pixelated; }
  body.alarm #stars { opacity:.55; }
  body::after { /* CRT scanlines */
    content:""; position:fixed; inset:0; pointer-events:none; z-index:5;
    background:repeating-linear-gradient(to bottom, rgba(0,0,0,.18) 0 2px, transparent 2px 4px);
  }
  .hazard {
    position:fixed; left:0; right:0; height:22px; z-index:4;
    background:repeating-linear-gradient(-45deg, var(--yellow) 0 14px, #111 14px 28px);
    animation:slide 1s steps(4) infinite;
  }
  .hazard.top { top:0; } .hazard.bottom { bottom:0; }
  @keyframes slide { to { background-position:39.6px 0; } }
  #bot { width:min(40vmin, 300px); height:min(40vmin, 300px); image-rendering:pixelated; }
  h1 {
    font-size:clamp(2.2rem, 8vw, 5rem); letter-spacing:.12em; color:var(--yellow);
    text-shadow:4px 4px 0 var(--red), 8px 8px 0 #000; margin:.2em 0 .25em;
    animation:flash 1s steps(1) infinite;
  }
  @keyframes flash { 50% { color:#fff; } }
  .big { font-size:clamp(1.2rem, 3.6vw, 2.2rem); font-weight:bold; min-height:1.4em; }
  .cursor { display:inline-block; width:.6em; background:var(--yellow); animation:blink .8s steps(1) infinite; }
  @keyframes blink { 50% { opacity:0; } }
  .logged { margin-top:.5em; color:#ff8fa3; font-weight:bold; letter-spacing:.06em; display:none; }
  .langs { margin-top:.8em; font-size:clamp(.9rem, 2vw, 1.15rem); color:#c9c3e6; line-height:1.6; }
  .tried { margin-top:1.1em; font-size:clamp(.8rem, 1.8vw, 1rem); color:#ffb3c1; }
  .tried code { background:#000; color:var(--cyan); padding:.15em .5em; word-break:break-all; }
  .searched { margin-top:1.1em; font-size:clamp(1rem, 2.4vw, 1.4rem); color:#fff; font-weight:bold; }
  .searched code { background:var(--red); color:#fff; padding:.1em .5em; word-break:break-word; box-shadow:4px 4px 0 #000; }
  .altf4 { display:none; margin-top:1em; font-size:clamp(.75rem, 1.5vw, .9rem); color:#c9c3e6; }
  .foot {
    margin-top:1.6em; font-size:clamp(.75rem, 1.6vw, .95rem); letter-spacing:.08em;
    color:#0d0221; background:var(--yellow); padding:.35em .9em; box-shadow:4px 4px 0 #000;
  }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation:none !important; }
  }
</style>
</head>
<body>
<canvas id="stars" width="200" height="120" aria-hidden="true"></canvas>
<div class="hazard top" aria-hidden="true"></div>

<main>
  <canvas id="bot" width="26" height="26" role="img" aria-label="Pixel robot shaking its finger"></canvas>
  <h1 id="head">EXAM MODE</h1>
  <p class="big"><span id="msg">Do not try to cheat.</span><span class="cursor">&nbsp;</span></p>
  <p class="logged" id="logged">Every attempt is logged.</p>
  <p class="langs">Kein Internet während der Prüfung.<br>Pas d'internet pendant l'épreuve.</p>
  <p class="searched" id="searched">You searched for: <code>{{SEARCH}}</code></p>
  <p class="tried" id="tried">You tried to open: <code>{{TRIED}}</code></p>
  <p class="foot" id="foot">EXAM MODE ACTIVE &middot; GOOD LUCK</p>
  <p class="altf4" id="altf4">Press Alt+F4 to close this page and get back to your exam.</p>
</main>

<div class="hazard bottom" aria-hidden="true"></div>

<script>
(() => {
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  // Data comes from the Linux page server, or from the address (?n=3&tried=...&alt=1) on Windows
  const q = new URLSearchParams(location.search);
  const COUNT = parseInt("{{COUNT}}", 10) || parseInt(q.get("n"), 10) || 0;   // attempt number, 0 = start page

  // ---- Texts by attempt ----------------------------------------------------
  const code = document.querySelector("#tried code");
  if (code.textContent.includes("{{") && q.get("tried")) code.textContent = q.get("tried").slice(0, 200);
  if (q.get("alt") === "1") document.getElementById("altf4").style.display = "block";
  const searchCode = document.querySelector("#searched code");
  if (searchCode.textContent.includes("{{") && q.get("search")) searchCode.textContent = q.get("search").slice(0, 120);
  if (!searchCode.textContent.trim() || searchCode.textContent.includes("{{")) {
    document.getElementById("searched").style.display = "none";
  } else {
    document.getElementById("tried").style.display = "none";   // the search says enough
  }
  if (!code.textContent.trim() || code.textContent.includes("{{")) {
    document.getElementById("tried").style.display = "none";
  }
  if (COUNT > 0) {
    const heads = ["NICE TRY!", "AGAIN?!", "SERIOUSLY?!", "SERIOUSLY?!", "GAME OVER"];
    document.getElementById("head").textContent = heads[Math.min(COUNT, 5) - 1];
    document.getElementById("foot").textContent = "ATTEMPT #" + COUNT + " · GET BACK TO WORK";
    document.title = "Nice try! Exam mode";
    if (COUNT >= 2) document.getElementById("logged").style.display = "block";
  }

  // Typewriter effect
  const msg = document.getElementById("msg");
  const full = msg.textContent;
  if (!still) {
    let i = 0;
    msg.textContent = "";
    const type = () => {
      msg.textContent = full.slice(0, ++i);
      setTimeout(type, i >= full.length ? 2600 : 85);
      if (i >= full.length) i = 0;
    };
    setTimeout(type, 400);
  }

  // ---- Alarm sound (8-bit, made with Web Audio, gets harder each attempt) --
  function playAlarm(ctx, level) {
    const t0 = ctx.currentTime + 0.05;
    const comp = ctx.createDynamicsCompressor();
    comp.threshold.value = -12; comp.ratio.value = 8;
    const master = ctx.createGain(); master.gain.value = 0.9;
    master.connect(comp); comp.connect(ctx.destination);
    const drive = ctx.createWaveShaper();            // distortion for the buzzer
    const curve = new Float32Array(1024);
    for (let i = 0; i < 1024; i++) curve[i] = Math.tanh((i / 511.5 - 1) * 6);
    drive.curve = curve; drive.connect(master);

    const tone = (type, f0, f1, start, dur, vol, out = master) => {
      const o = ctx.createOscillator(), g = ctx.createGain();
      o.type = type;
      o.frequency.setValueAtTime(f0, start);
      if (f1 !== f0) o.frequency.linearRampToValueAtTime(f1, start + dur);
      g.gain.setValueAtTime(0, start);
      g.gain.linearRampToValueAtTime(vol, start + 0.01);
      g.gain.setValueAtTime(vol, start + dur - 0.03);
      g.gain.linearRampToValueAtTime(0, start + dur);
      o.connect(g); g.connect(out);
      o.start(start); o.stop(start + dur + 0.02);
    };

    let t = t0;
    for (let i = 0; i < 2; i++) {                     // BZZZT BZZZT
      tone("square", 98, 90, t, 0.32, 0.6, drive);
      tone("sawtooth", 104, 95, t, 0.32, 0.4, drive);
      t += 0.42;
    }
    for (let i = 0; i < Math.min(level, 3); i++) {    // siren, one sweep per attempt
      tone("sawtooth", 520, 1400, t, 0.28, 0.3);
      tone("sawtooth", 1400, 520, t + 0.28, 0.28, 0.3);
      t += 0.56;
    }
    if (level >= 2) {                                 // 8-bit "game over"
      [784, 659, 523, 392].forEach((f, i) => tone("square", f, f, t + i * 0.13, 0.12, 0.35));
      t += 0.52;
      tone("square", 196, 175, t, 0.6, 0.4);
      t += 0.65;
    }
    if (level >= 3) {                                 // klaxon honks
      for (let i = 0; i < 3; i++) {
        tone("square", 440, 440, t, 0.18, 0.4, drive);
        tone("square", 466, 466, t, 0.18, 0.3, drive);
        t += 0.26;
      }
    }
    for (let i = 0; t - t0 < 10; i++) {               // keep going: the alarm lasts at least 10 s, however low the attempt count
      if (i % 4 === 0) {
        tone("square", 98, 90, t, 0.32, 0.6, drive);
        tone("sawtooth", 104, 95, t, 0.32, 0.4, drive);
        t += 0.42;
      }
      tone("sawtooth", 520, 1400, t, 0.28, 0.3);
      tone("sawtooth", 1400, 520, t + 0.28, 0.28, 0.3);
      t += 0.56;
    }
    return t - t0;
  }
  window.playAlarm = playAlarm;   // used by tests

  function alarm() {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    const ctx = new AC();
    let played = false;
    const go = () => {
      if (played || ctx.state !== "running") return;
      played = true;
      playAlarm(ctx, COUNT);
      if (!still) {
        document.body.classList.add("alarm");
        document.querySelector("main").classList.add("shake");
      }
    };
    ctx.resume().then(go).catch(() => {});
    // If the browser still blocks sound, the first click or key press starts it
    const unlock = () => ctx.resume().then(go);
    addEventListener("pointerdown", unlock, { once: true });
    addEventListener("keydown", unlock, { once: true });
  }
  if (COUNT > 0) alarm();

  // ---- Pixel robot ---------------------------------------------------------
  const bot = document.getElementById("bot").getContext("2d");
  const SPRITE = [
    ".......SS.......",
    "......SSSS......",
    ".......KK.......",
    "..KKKKKKKKKKKK..",
    "..KLLLLLLLLLLK..",
    "..KLDDDDDDDDLK..",
    "..KLDEEDDEEDLK..",
    "..KLDEEDDEEDLK..",
    "..KLDDDDDDDDLK..",
    "..KLDDMMMMDDLK..",
    "..KLDMDDDDMDLK..",
    "..KLLLLLLLLLLK..",
    "..KKKKKKKKKKKK..",
    ".....KGGGGK.....",
    "..KKKKKKKKKKKK..",
    "..KGGGGSSGGGGK..",
    "..KGGGSSSSGGGK..",
    "..KGGGGSSGGGGK..",
    "..KGGGGGGGGGGK..",
    "..KKKKKKKKKKKK..",
    "...KKK....KKK...",
    "..KKKK....KKKK..",
  ];
  const angry = COUNT >= 3;
  const C = { K:"#0a0a12", L:"#eef2f6", G:"#b8c0cc", D:"#14213d", E: angry ? "#ff1f1f" : "#4cc9f0", M:"#ff4d6d" };
  const px = (x, y, c) => { bot.fillStyle = c; bot.fillRect(x, y, 1, 1); };

  function drawBot(t) {
    const fast  = COUNT > 0 ? 2 : 1;
    const on    = still ? true : Math.floor(t * fast / 250) % 2 === 0;
    const wag   = still ? 0 : [-1, 0, 1, 0][Math.floor(t * fast / 140) % 4];
    const blink = !still && !angry && (t % 3200) < 160;
    const ox = 3, oy = still ? 2 : 2 + (Math.floor(t / 500) % 2);
    bot.clearRect(0, 0, 26, 26);

    SPRITE.forEach((row, y) => [...row].forEach((ch, x) => {
      if (ch === ".") return;
      let c = C[ch];
      if (ch === "S") c = on ? "#ff1f1f" : "#5a0b0b";
      if (ch === "E") c = blink ? C.D : C.E;
      px(ox + x, oy + y, c);
    }));
    if (angry) [[5,6],[10,6]].forEach(([x, y]) => px(ox + x, oy + y, C.D));  // slanted angry eyes
    if (on) {  // siren rays
      [[7,-2],[8,-2],[5,-1],[10,-1],[4,1],[11,1]].forEach(([x, y]) => px(ox + x, oy + y, "#ff8fa3"));
    }
    // raised arm with wagging finger
    [[14,14],[15,13],[16,12],[16,11],[16,10]].forEach(([x, y]) => px(ox + x, oy + y, C.G));
    [[15,8],[16,8],[17,8],[15,9],[16,9],[17,9]].forEach(([x, y]) => px(ox + x, oy + y, C.L));
    [5,6,7].forEach(y => px(ox + 16 + wag, oy + y, C.L));
  }

  // ---- Pixel starfield -----------------------------------------------------
  const sc = document.getElementById("stars").getContext("2d");
  const stars = Array.from({ length: 90 }, () => ({
    x: Math.random() * 200, y: Math.random() * 120,
    v: 0.15 + Math.random() * 0.9,
  }));
  function drawStars() {
    sc.fillStyle = "#1a0b3b"; sc.fillRect(0, 0, 200, 120);
    for (const s of stars) {
      if (!still) { s.x -= s.v; if (s.x < 0) { s.x = 200; s.y = Math.random() * 120; } }
      sc.fillStyle = s.v > 0.7 ? "#ffffff" : s.v > 0.4 ? "#9d8df1" : "#4b3a8c";
      sc.fillRect(Math.floor(s.x), Math.floor(s.y), 1, 1);
    }
  }

  function frame(t) { drawStars(); drawBot(t); if (!still) requestAnimationFrame(frame); }
  requestAnimationFrame(frame);
})();
</script>
</body>
</html>
HTMLEOF
}

write_units() {
    local py; py=$(command -v python3)
    cat > "$UNIT" <<EOF
[Unit]
Description=Network policy service
Wants=network-pre.target
After=network-pre.target
RefuseManualStop=yes

[Service]
Type=simple
RuntimeDirectory=$NAME
RuntimeDirectoryMode=0700
ExecStartPre=+$BIN _prestart
ExecStart=$py $RUN/server.py $PORT $TLS_PORT
ExecStopPost=+$BIN _rules-down
Restart=always
RestartSec=2
DynamicUser=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
EOF

    cat > "$GUARD_SVC" <<EOF
[Unit]
Description=Network policy check

[Service]
Type=oneshot
ExecStart=$BIN _guard
EOF

    cat > "$GUARD_TIMER" <<EOF
[Unit]
Description=Network policy check timer
RefuseManualStop=yes

[Timer]
OnBootSec=15s
OnUnitActiveSec=15s
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF
}

# "systemctl stop" is refused while the lock runs. A temporary drop-in in /run
# lifts that, only for as long as this script needs to stop or restart it.
stoppable_units() {
    echo "$NAME.service $NAME-guard.timer"
    [[ -f $AGENT_UNIT ]] && echo "$NAME-agent.service"
    return 0
}
allow_stop() {
    local u
    for u in $(stoppable_units); do
        mkdir -p "/run/systemd/system/$u.d"
        printf '[Unit]\nRefuseManualStop=no\n' > "/run/systemd/system/$u.d/zz-unlock.conf"
    done
    systemctl daemon-reload
}
forbid_stop() {
    local u
    for u in "$NAME.service" "$NAME-guard.timer" "$NAME-agent.service"; do
        rm -f "/run/systemd/system/$u.d/zz-unlock.conf"
        rmdir "/run/systemd/system/$u.d" 2>/dev/null || true
    done
    systemctl daemon-reload
}

# -----------------------------------------------------------------------------
#  Commands
# -----------------------------------------------------------------------------
preflight() {
    command -v iptables >/dev/null || die "iptables is missing. Install it with: sudo apt install iptables"
    command -v python3  >/dev/null || die "python3 is missing. Install it with: sudo apt install python3"
    command -v openssl  >/dev/null || die "openssl is missing. Install it with: sudo apt install openssl"
    command -v systemctl >/dev/null || die "systemd is required"
}

cmd_on() {
    preflight
    if [[ ! -f $PASS ]]; then
        set_password
    elif [[ -f $UNIT ]]; then
        echo "The lock is already installed. Enter the password to apply the new settings."
        verify_password
    fi
    do_on
}

# The actual work of "on": no password question (the panel agent calls it through _apply)
do_on() {
    preflight
    validate_settings
    local was_installed=0
    [[ -f $UNIT ]] && was_installed=1

    if [[ $was_installed == 1 ]]; then
        allow_stop
        systemctl stop "$NAME-guard.timer" 2>/dev/null || true
    fi
    unprotect_all
    make_hidden
    make_ca

    cat > "$CONF" <<EOF
PORT="$PORT"
ALLOW_USERS="$ALLOW_USERS"
ALLOW_HOSTS="$ALLOW_HOSTS"
STRICT="$STRICT"
EOF
    chmod 600 "$CONF"
    local self; self=$(readlink -f "${BASH_SOURCE[0]}")
    [[ $self == "$BIN" ]] || install -m 700 "$self" "$BIN"
    write_page
    write_server
    write_units
    browsers_on
    protect_all

    [[ $was_installed == 1 ]] || allow_stop
    systemctl daemon-reload
    systemctl enable "$NAME" "$NAME-guard.timer" >/dev/null 2>&1
    systemctl restart "$NAME"
    systemctl restart "$NAME-guard.timer"
    forbid_stop
    sleep 1

    if systemctl is-active --quiet "$NAME"; then
        log state "lock turned on (user: ${SUDO_USER:-root}, STRICT=$STRICT${ALLOW_HOSTS:+, allowed: $ALLOW_HOSTS})"
        echo "Exam lock is ON."
        echo "  Web pages for students   -> blocked (http and https), warning page with alarm"
        echo "  sudo apt update/install  -> still works"
        echo "  Protection               -> password, stop refused, guard every 15 s"
        [[ $STRICT == 1 ]] && echo "  STRICT mode              -> all other outgoing ports blocked too"
        [[ -n $ALLOW_HOSTS ]] && echo "  Still allowed            -> $ALLOW_HOSTS"
        echo "Close and reopen the browser so it shows the new start page."
        echo "Turn it off with: sudo $NAME off"
    else
        journalctl -u "$NAME" -n 20 --no-pager || true
        die "the service did not start (see the log above)"
    fi
}

cmd_off() {
    if [[ ! -f $UNIT ]] && ! iptables -w -S $CHAIN >/dev/null 2>&1; then
        echo "Exam lock is already off."
        return 0
    fi
    verify_password
    do_off
    if [[ -f $AGENT_JSON ]]; then
        echo "This computer is connected to a control panel: it switches the lock on again"
        echo "within seconds if the panel still has the group locked."
    fi
}

# The actual work of "off". Keeps the panel agent (unit, script, settings) in place.
do_off() {
    allow_stop
    systemctl disable --now "$NAME-guard.timer" >/dev/null 2>&1 || true
    systemctl disable --now "$NAME" >/dev/null 2>&1 || true
    unprotect_all
    rules_down
    rm -f "$UNIT" "$GUARD_SVC" "$GUARD_TIMER" "$CONF"
    rm -rf "$WWW" "$RUN"
    browsers_off
    forbid_stop
    protect "$BIN" "$PASS" "$CA_KEY" "$CA_CRT" "$LEAF_KEY" "$AGENT_PY" "$AGENT_JSON" "$AGENT_UNIT"   # kept for next time
    log state "lock turned off (user: ${SUDO_USER:-root})"
    echo "Exam lock is OFF. Restart the browser to get the normal start page back."
}

# -----------------------------------------------------------------------------
#  Control panel agent (only when connected): runs as root, talks to the panel
# -----------------------------------------------------------------------------
write_agent() {
    cat > "$AGENT_PY" <<'PYEOF'
#!/usr/bin/env python3
"""netpolicy panel agent (root, stdlib only).

Every few seconds: send state, logged-in users and new events to the panel, then
make the lock match what the panel says. Panel unreachable = change nothing.
"""
import glob, json, os, pathlib, re, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

VERSION = "@VERSION@"
HIDDEN = pathlib.Path(os.environ.get("NETPOLICY_HIDDEN", "/var/lib/.netpolicy"))
RUN = pathlib.Path(os.environ.get("NETPOLICY_RUN", "/run/netpolicy"))
BIN = os.environ.get("NETPOLICY_BIN", "/usr/local/sbin/netpolicy")
CONF, CFG, OFFSETS = HIDDEN / "config", HIDDEN / "agent.json", HIDDEN / "agent-offsets.json"
FILES = [HIDDEN / "events.tsv", RUN / "events.tsv"]
ALLOW_OK = re.compile(r"^[A-Za-z0-9. -]*$")
KINDS = ("attempt", "tamper", "state", "info", "app", "web")


def call(cfg, path, payload, timeout=15):
    req = urllib.request.Request(cfg["url"] + path, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": "netpolicy-agent",
                                          "Authorization": "Bearer " + cfg.get("token", "")})
    with urllib.request.urlopen(req, timeout=timeout) as r:   # system CA store
        return json.load(r)


def save_cfg(url, token, group, join=""):
    old = os.umask(0o077)
    data = json.dumps(dict({"url": url, "token": token, "group": group}, **({"join": join} if join else {})))
    try:
        CFG.write_text(data)
    except PermissionError:   # on a connected machine agent.json is write-protected (chattr +i): lift it for this one write
        subprocess.run(["chattr", "-i", str(CFG)], env=CMD_ENV, capture_output=True, timeout=20)
        try:
            CFG.write_text(data)
        finally:
            subprocess.run(["chattr", "+i", str(CFG)], env=CMD_ENV, capture_output=True, timeout=20)
    os.umask(old)


def register(url, key, group, **extra):
    host = subprocess.run(["hostname"], capture_output=True, text=True).stdout.strip()[:63] or "linux"
    host = re.sub(r"[^A-Za-z0-9.-]", "-", host)
    r = call({"url": url}, "/api/agent/enroll", dict({"key": key, "hostname": host, "os": "linux", "group": group}, **extra))
    save_cfg(url, r["token"], group)
    return r["token"]


def enroll():
    url, group = sys.argv[2], sys.argv[3]
    if os.environ.get("NETPOLICY_TEMPLATE"):   # template for cloning: no identity, each copy enrols itself on first boot
        save_cfg(url, "", group, join=os.environ["NETPOLICY_ENROLL_KEY"])
        return
    try:
        prev = json.loads(CFG.read_text()).get("token", "")   # running connect again on the same machine keeps its row
    except (OSError, ValueError):
        prev = ""
    try:
        register(url, os.environ["NETPOLICY_ENROLL_KEY"], group, prev=prev)
    except urllib.error.HTTPError as e:
        sys.exit("The panel refused: %s %s" % (e.code, e.read()[:200].decode("utf-8", "replace")))
    except Exception as e:
        sys.exit("Cannot reach the panel: %s" % e)


def app_snapshot():
    """Desktop apps of normal users right now: {name: user}. GNOME starts each app in its own app-*.scope unit."""
    apps = {}
    for d in glob.glob("/proc/[0-9]*"):
        try:
            if os.stat(d).st_uid < 1000:
                continue
            cg = pathlib.Path(d, "cgroup").read_text()
            unit = re.search(r"/app\.slice/(?:[^/]+/)*((?:app|snap)[^/]*)\.scope", cg)
            if not unit:
                continue
            name = unit.group(1)
            name = re.sub(r"^app-(?:gnome-|kde-|flatpak-)?", "", name)
            name = re.sub(r"-[0-9a-f-]{6,}$|-\d+$", "", name).replace("\\x2d", "-")
            name = re.sub(r"^snap\.[^.]+\.", "", name) if name.startswith("snap.") else name
            name = (name.rsplit(".", 1)[-1] if name.count(".") >= 2 else name)[:40]
            apps.setdefault(re.sub(r"[^A-Za-z0-9._ -]", "?", name) or "?", pwd_name(os.stat(d).st_uid))
        except (OSError, ValueError):
            continue
    return apps


def pwd_name(uid):
    import pwd
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


APPS = None   # last snapshot the panel has seen; None = log is off


def app_events(on):
    """Opened/closed lines since the last poll; the first snapshot only sets the baseline."""
    global APPS
    if not on:
        APPS = None
        return [], None
    now = app_snapshot()
    if APPS is None:
        return [], now
    t = int(time.time())
    ev = [{"t": t, "kind": "app", "text": "opened %s (%s)" % (n, u)} for n, u in now.items() if n not in APPS]
    ev += [{"t": t, "kind": "app", "text": "closed %s (%s)" % (n, u)} for n, u in APPS.items() if n not in now]
    return ev[:50], now


def pc_name():
    try:
        t = (HIDDEN / "pcname").read_text().strip()
    except OSError:
        return ""
    return t if len(t) <= 40 and not re.search(r"[<>\x00-\x1f]", t) else ""


def inspect_path(v):
    """A folder the inspector may list: a root itself or below one, after resolving symlinks a student may have planted."""
    if v != "/":
        v = v.rstrip("/")
        if v not in ROOTS:
            s_path(v)
        real = os.path.realpath(v)
        if not any(real == r or real.startswith(r + "/") for r in ROOTS):
            raise StepError("path leaves the allowed folders")
    return v


def inspect(req):
    """Read only: users and groups of normal accounts, and the entries of one folder. No file content."""
    out = {"id": req["id"], "path": str(req.get("path") or "/")[:300]}
    try:
        people = {p.pw_name: p for p in pwd.getpwall() if 1000 <= p.pw_uid < 65534}
        members = {}
        for g in grp.getgrall():
            for n in g.gr_mem:
                members.setdefault(n, []).append(g.gr_name)
        for n, p in people.items():
            members.setdefault(n, [])
            try:
                pg = grp.getgrgid(p.pw_gid).gr_name
            except KeyError:
                pg = str(p.pw_gid)
            if pg not in members[n]:
                members[n].append(pg)
        out["users"] = [{"name": n, "uid": p.pw_uid, "home": p.pw_dir, "groups": members[n][:30]} for n, p in sorted(people.items())][:200]
        out["groups"] = [{"name": g.gr_name, "gid": g.gr_gid, "members": g.gr_mem[:60]} for g in sorted(grp.getgrall(), key=lambda g: g.gr_name)
                         if g.gr_gid >= 1000 and g.gr_gid < 65534 or any(m in people for m in g.gr_mem)][:200]
        path = inspect_path(out["path"])
        out["path"] = path
        names = [(r, True) for r in ROOTS if os.path.isdir(r)] if path == "/" else None
        ents = []
        if names is not None:
            ents = [{"name": r, "type": "dir", "owner": "", "group": "", "mode": "", "size": 0} for r, _ in names]
        else:
            with os.scandir(path) as it:
                for e in it:
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    kind = "link" if e.is_symlink() else "dir" if stmod.S_ISDIR(st.st_mode) else "file"
                    try:
                        o = pwd.getpwuid(st.st_uid).pw_name
                    except KeyError:
                        o = str(st.st_uid)
                    try:
                        gr = grp.getgrgid(st.st_gid).gr_name
                    except KeyError:
                        gr = str(st.st_gid)
                    ents.append({"name": e.name[:120], "type": kind, "owner": o, "group": gr, "mode": "%o" % (st.st_mode & 0o777), "size": st.st_size})
                    if len(ents) >= 300:
                        break
            ents.sort(key=lambda x: (x["type"] != "dir", x["name"].lower()))
        out["entries"] = ents
    except (StepError, OSError) as e:
        out["error"] = str(e)[:200]
    return out


INSPECT_OUT = None   # the answer to the panel's last inspector request, sent with the next poll


def boot_id():
    try:
        return pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""


def load_offsets():
    try:
        return json.loads(OFFSETS.read_text())
    except (OSError, ValueError):
        return {}


def read_new(offsets):
    """New complete lines of both event files -> (events, new offsets)."""
    events, new = [], dict(offsets)
    for f in FILES:
        try:
            st = f.stat()
        except OSError:
            continue
        ino, off = offsets.get(str(f), [None, 0])
        if ino != st.st_ino or st.st_size < off:   # file was recreated (/run/netpolicy on every restart) or truncated
            off = 0
        with open(f, "rb") as fh:
            fh.seek(off)
            data = fh.read(256 * 1024)
        end = data.rfind(b"\n") + 1
        for line in data[:end].decode("utf-8", "replace").splitlines():
            parts = line.split("\t", 2)
            if len(parts) == 3 and parts[0].isdigit():
                events.append({"t": int(parts[0]), "kind": parts[1] if parts[1] in KINDS else "info", "text": parts[2][:300]})
        new[str(f)] = [st.st_ino, off + end]
    events.sort(key=lambda e: e["t"])
    return events, new


def is_active():
    return subprocess.run(["systemctl", "is-active", "--quiet", "netpolicy"]).returncode == 0


def local_config():
    out = {}
    try:
        for line in CONF.read_text().splitlines():
            k, _, v = line.partition("=")
            out[k] = v.strip('"')
    except OSError:
        pass
    return out.get("STRICT", "0"), out.get("ALLOW_HOSTS", "")


def applied():
    """What this machine enforces right now, so the panel can show 'applied'. With the lock off the panel ignores it."""
    if not is_active():
        return {"strict": False, "hosts": ""}
    strict, hosts = local_config()
    return {"strict": strict == "1", "hosts": hosts}


def users():
    try:
        who = subprocess.run(["who"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return ""
    return " ".join(sorted({ln.split()[0] for ln in who.splitlines() if ln.split()}))


def apply(cfg, want):
    strict = "1" if want.get("strict") else "0"
    hosts = " ".join(str(want.get("allow_hosts", "")).split())
    active = is_active()
    env = dict(os.environ, NETPOLICY_AGENT_TOKEN=cfg["token"], STRICT=strict, ALLOW_HOSTS=hosts)
    if want.get("lock"):
        if not ALLOW_OK.fullmatch(hosts):
            print("panel sent invalid allow_hosts, ignored", flush=True)
            return
        if not active or local_config() != (strict, hosts):
            cmd = "on"
        else:
            return
    elif active:
        cmd = "off"
    else:
        return
    notify = bool(want.get("notify")) and bool(want.get("lock")) != active   # only when the lock really changes
    r = subprocess.run([BIN, "_apply", cmd], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180)
    print("apply %s: exit %s %s" % (cmd, r.returncode, (r.stdout + r.stderr)[-300:].replace("\n", " ")), flush=True)
    if r.returncode:
        time.sleep(10)
    elif notify:
        notify_users(bool(want.get("lock")))


def web_events(on):
    """Domain names the PC looked up (systemd-resolved debug log), nothing else: no pages, no searches, no user names."""
    global WEB_ON, WEB_SINCE
    if not on:
        if WEB_ON:
            WEB_ON = False
            subprocess.run(["resolvectl", "log-level", "info"], env=CMD_ENV, capture_output=True, timeout=20)
        return []
    now = int(time.time())
    if not WEB_ON:
        WEB_ON, WEB_SINCE = True, now
        subprocess.run(["resolvectl", "log-level", "debug"], env=CMD_ENV, capture_output=True, timeout=20)
        notice("This PC logs the web sites (domain names only) that are visited during exams. Entries are deleted after 14 days.", "Logging is on")
        return []
    r = subprocess.run(["journalctl", "-u", "systemd-resolved", "--since", "@%d" % WEB_SINCE, "-o", "cat", "--no-pager", "-q"],
                       env=CMD_ENV, capture_output=True, text=True, timeout=30)
    WEB_SINCE = now
    panel = urllib.parse.urlparse(json.loads(CFG.read_text())["url"]).hostname or ""
    out = []
    for d in dict.fromkeys(m.lower() for m in WEB_RE.findall(r.stdout)):
        if not DOMAIN_RE.match(d) or d == panel or d.endswith((".local", ".arpa", ".internal", ".lan")) or now - WEB_SEEN.get(d, 0) < 600:
            continue
        WEB_SEEN[d] = now
        out.append({"t": now, "kind": "web", "text": "visited " + d})
    for d in [d for d, t in WEB_SEEN.items() if now - t > 3600]:
        del WEB_SEEN[d]
    return out[:40]


def notify_users(on):
    notice("Exam mode is ON: internet is blocked." if on else "Exam mode is OFF: internet is open again.")


def notice(msg, title="Exam mode"):
    """Fixed text, shown to each logged-in desktop user. The panel sends no text."""
    for bus in glob.glob("/run/user/[0-9]*/bus"):
        uid = bus.split("/")[3]
        if int(uid) < 1000:
            continue
        try:
            subprocess.run(["runuser", "-u", pwd.getpwuid(int(uid)).pw_name, "--", "env",
                            "DBUS_SESSION_BUS_ADDRESS=unix:path=" + bus, "notify-send", "-u", "critical",
                            "-a", title, title, msg],
                           env=CMD_ENV, capture_output=True, timeout=10)
        except Exception as e:   # no notify-send, user gone: the lock itself is already right
            print("notify failed: %s" % e, flush=True)


# ---- exam setups: fixed step types, run as root, checked again here (same rules as the panel) ----
import grp, posixpath, pwd, shutil, stat as stmod
ROOTS = ("/home", "/srv", "/opt", "/mnt", "/media", "/tmp", "/exam", "/data")
PATH_RE = re.compile(r"^/[A-Za-z0-9 _.@+/-]{1,300}$")
NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
MODE_RE = re.compile(r"^[0-7]{3,4}$")
PRIVILEGED = {"root", "sudo", "adm", "admin", "wheel", "shadow", "disk", "docker", "lxd", "staff", "video0"}
CMD_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}
RESULTS = HIDDEN / "agent-results.json"
APPLOG = False   # the group switch, learned from the panel
WEBLOG = False
WEB_ON, WEB_SINCE, WEB_SEEN = False, 0, {}
WEB_RE = re.compile(r"Looking up RR for (\S+?)\.? IN (?:A|AAAA|HTTPS)\b")
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")


class StepError(Exception):
    pass


def s_path(v, deleting=False):
    if not isinstance(v, str) or not PATH_RE.fullmatch(v) or posixpath.normpath(v) != v:
        raise StepError("invalid path")
    root = next((r for r in ROOTS if v.startswith(r + "/")), None)
    if not root or (deleting and root == "/home" and v.count("/") < 3):
        raise StepError("path not allowed: " + v)
    return v


def s_name(v):
    if not isinstance(v, str) or not NAME_RE.fullmatch(v):
        raise StepError("invalid name")
    return v


def sh(*cmd, stdin=None):
    r = subprocess.run(cmd, env=CMD_ENV, input=stdin, capture_output=True, text=True, timeout=60)
    if r.returncode:
        raise StepError("%s failed: %s" % (cmd[0], (r.stderr or r.stdout).strip()[:200]))


APT_ENV = dict(CMD_ENV, DEBIAN_FRONTEND="noninteractive")
APT = ("apt-get", "-y", "-q", "-o", "DPkg::Lock::Timeout=300", "-o", "Dpkg::Options::=--force-confold")
PKG_KEEP = {"sudo", "systemd", "apt", "dpkg", "bash", "coreutils", "python3", "openssh-server", "network-manager", "netplan.io",
            "nftables", "iptables", "ubuntu-desktop", "ubuntu-minimal", "ubuntu-standard", "gdm3", "snapd", "libc6", "grub-pc", "grub-efi-amd64"}
SNAP_KEEP = {"snapd", "core", "bare"}


def run_apt(*args, timeout=1800):
    r = subprocess.run(APT + args, env=APT_ENV, capture_output=True, text=True, timeout=timeout)
    if r.returncode:
        raise StepError("apt-get %s failed: %s" % (args[0], (r.stderr or r.stdout).strip()[-200:]))
    return r.stdout


def pkg_step(st, undo):
    t, via, pkgs = st["type"], st.get("via") or "apt", st.get("pkgs")
    if not isinstance(pkgs, list) or not 1 <= len(pkgs) <= 20 or not all(isinstance(x, str) and re.fullmatch(r"[a-z0-9][a-z0-9+.:-]{0,63}", x) for x in pkgs) \
            or via not in ("apt", "snap"):
        raise StepError("invalid package list")
    if (t == "pkg_remove") != undo:   # remove (or undo of install)
        if via == "snap":
            if SNAP_KEEP & set(pkgs) or any(p.startswith(("gnome-", "gtk-", "mesa-")) for p in pkgs):
                raise StepError("protected snap")
            have = set(subprocess.run(["snap", "list"], env=CMD_ENV, capture_output=True, text=True, timeout=60).stdout.split())
            for p in [p for p in pkgs if p in have]:
                r = subprocess.run(["snap", "remove", p], env=CMD_ENV, capture_output=True, text=True, timeout=600)
                if r.returncode:
                    raise StepError("snap remove %s failed: %s" % (p, r.stderr.strip()[-200:]))
            return "snap removed " + " ".join(pkgs)
        if PKG_KEEP & set(pkgs):
            raise StepError("protected package")
        sim = run_apt("-s", "remove", *pkgs)   # refuse if the dependency chain would remove something vital
        hit = PKG_KEEP & {l.split()[1].split(":")[0] for l in sim.splitlines() if l.startswith("Remv ")}
        if hit:
            raise StepError("would also remove " + ", ".join(sorted(hit)))
        run_apt("remove", *pkgs)
        return "removed " + " ".join(pkgs)
    if via == "snap":
        for p in pkgs:
            r = subprocess.run(["snap", "install", p], env=CMD_ENV, capture_output=True, text=True, timeout=1800)
            if r.returncode:
                raise StepError("snap install %s failed: %s" % (p, r.stderr.strip()[-200:]))
        return "snap installed " + " ".join(pkgs)
    run_apt("install", *pkgs)
    return "installed " + " ".join(pkgs)


def user_info(name):
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


def group_info(name):
    try:
        return grp.getgrnam(name)
    except KeyError:
        return None


def ids(owner, group):
    u, g = user_info(owner), group_info(group)
    if not u or not g:
        raise StepError("unknown owner or group (create them in an earlier step)")
    return u.pw_uid, g.gr_gid


def make_dirs(path, uid, gid, mode):
    """mkdir -p without ever following a symlink (a student could plant one)."""
    cur = ""
    for part in path.strip("/").split("/"):
        cur += "/" + part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            os.mkdir(cur, 0o700)
            os.chown(cur, uid, gid)
            os.chmod(cur, int(mode, 8))
            continue
        if not stmod.S_ISDIR(st.st_mode):
            raise StepError("not a folder (or a symlink): " + cur)


def remove(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stmod.S_ISDIR(st.st_mode):
        shutil.rmtree(path)       # does not follow symlinks inside
    else:
        os.unlink(path)


def run_step(st, undo=False):
    t = st.get("type")
    if t in ("dir", "file"):
        path = s_path(st.get("path"))
        owner = s_name(st.get("owner") or "root")
        group = s_name(st.get("group") or owner)
        mode = st.get("mode") or ("755" if t == "dir" else "644")
        if not isinstance(mode, str) or not MODE_RE.fullmatch(mode):
            raise StepError("invalid mode")
        if undo:
            remove(s_path(path, deleting=True))
            return "removed " + path
        uid, gid = ids(owner, group)
        if t == "dir":
            make_dirs(path, uid, gid, mode)
            os.chown(path, uid, gid, follow_symlinks=False)
            os.chmod(path, int(mode, 8))
            return "folder " + path
        content = st.get("content", "")
        if not isinstance(content, str) or len(content) > 65536 or "\0" in content:
            raise StepError("invalid content")
        parent = posixpath.dirname(path)
        make_dirs(parent, uid, gid, "755")
        if os.path.isdir(path) and not os.path.islink(path):
            raise StepError("a folder exists at " + path)
        tmp = "%s/.examlock-%d.tmp" % (parent, os.getpid())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                os.fchown(fh.fileno(), uid, gid)
                os.fchmod(fh.fileno(), int(mode, 8))
            os.replace(tmp, path)     # replaces a symlink itself, never writes through it
        finally:
            if os.path.lexists(tmp):
                os.unlink(tmp)
        return "file " + path
    if t == "delete":
        if undo:
            return "skipped (delete steps are not undone)"
        remove(s_path(st.get("path"), deleting=True))
        return "deleted " + st["path"]
    if undo and t in ("group_del", "user_del"):
        return "skipped (delete steps are not undone)"
    if t == "update":
        return "skipped (nothing to undo)" if undo else self_update()
    if t in ("apt_update", "apt_upgrade"):
        if undo:
            return "skipped (nothing to undo)"
        run_apt("update")
        if t == "apt_update":
            return "package lists updated"
        run_apt("upgrade")
        return "upgraded"
    if t in ("pkg_install", "pkg_remove"):
        return pkg_step(st, undo)
    if t in ("logout", "reboot"):
        if undo:
            return "skipped (nothing to undo)"
        AFTER.add(t)   # run after the result is saved, or the panel would never see it and the job would repeat
        return t + " after the other steps"
    if t in ("group", "group_del"):
        name = s_name(st.get("name"))
        if name in PRIVILEGED:
            raise StepError("privileged group")
        g = group_info(name)
        if (t == "group") != undo:
            if g and g.gr_gid < 1000:
                raise StepError("system group")
            if not g:
                sh("groupadd", name)
            return "group " + name
        if g:
            if not 1000 <= g.gr_gid < 60000:
                raise StepError("system group")
            sh("groupdel", name)
        return "group %s removed" % name
    if t in ("user", "user_del"):
        name = s_name(st.get("name"))
        u = user_info(name)
        if (t == "user") != undo:
            if u and u.pw_uid < 1000:
                raise StepError("system user")
            groups = st.get("groups") or []
            if not isinstance(groups, list) or len(groups) > 20:
                raise StepError("invalid groups")
            groups = [s_name(g) for g in groups]
            if set(groups) & PRIVILEGED:
                raise StepError("privileged group")
            for g in groups:
                if not group_info(g):
                    raise StepError("unknown group " + g)
            pw = st.get("password") or ""
            if not isinstance(pw, str) or len(pw) > 128 or any(c in pw for c in "\n\r\0"):
                raise StepError("invalid password")
            if not u:
                sh("useradd", "-m", "-s", "/bin/bash", *(["-G", ",".join(groups)] if groups else []), name)
            elif groups:
                sh("usermod", "-aG", ",".join(groups), name)
            if pw:
                sh("chpasswd", stdin="%s:%s\n" % (name, pw))
            return "user " + name
        if u:
            if not 1000 <= u.pw_uid < 60000:
                raise StepError("system user")
            if any(name in g.gr_mem and g.gr_name in PRIVILEGED for g in grp.getgrall()):
                raise StepError("admin account (sudo/adm ...): not deleted from the panel")
            sh("userdel", *(["-r"] if st.get("remove_home", True) or undo else []), name)
        return "user %s removed" % name
    raise StepError("unknown step type")


AFTER = set()


def self_update():
    """Download the agent script of the panel; if newer, install it and restart after the result is saved."""
    cfg = json.loads(CFG.read_text())
    req = urllib.request.Request(cfg["url"] + "/api/agent/script", headers={"Authorization": "Bearer " + cfg["token"], "User-Agent": "netpolicy-agent"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read(2 * 1024 * 1024)
    m = re.search(rb"^VERSION=([0-9.]+)\s*$", data, re.M)
    if not data.startswith(b"#!") or not m:
        raise StepError("the panel sent something that is not the agent script")
    new = m.group(1).decode()
    ver = lambda v: [int(x) for x in v.split(".") if x.isdigit()]
    if ver(new) <= ver(VERSION):
        return "already up to date (%s)" % VERSION
    tmp = HIDDEN / "agent-update.sh"
    tmp.write_bytes(data)
    try:
        if subprocess.run(["bash", "-n", str(tmp)]).returncode:
            raise StepError("the new script has a syntax error")
        r = subprocess.run(["bash", str(tmp), "_selfupdate"], env=dict(os.environ, NETPOLICY_AGENT_TOKEN=cfg["token"]),
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        if r.returncode:
            raise StepError("install failed: " + (r.stdout + r.stderr)[-200:].replace("\n", " "))
    finally:
        tmp.unlink(missing_ok=True)
    AFTER.add("restart")   # systemd (Restart=always) starts the new agent.py; the result is saved first
    return "updated %s -> %s, agent restarts" % (VERSION, new)


def run_after():
    """Logout / reboot / restart steps of finished jobs: the result is already on disk."""
    todo = set(AFTER)
    AFTER.clear()
    if "reboot" in todo:
        subprocess.run(["systemctl", "reboot"], timeout=30)
    elif "logout" in todo:   # desktop sessions only: an ssh session of the teacher stays
        out = subprocess.run(["loginctl", "list-sessions", "--no-legend"], capture_output=True, text=True, timeout=10).stdout
        for line in out.splitlines():
            f = line.split()
            if len(f) < 3 or not f[1].isdigit() or int(f[1]) < 1000:
                continue
            typ = subprocess.run(["loginctl", "show-session", f[0], "-p", "Type", "--value"], capture_output=True, text=True, timeout=10).stdout.strip()
            if typ in ("x11", "wayland", "mir"):
                subprocess.run(["loginctl", "terminate-session", f[0]], timeout=30)
    if "restart" in todo and "reboot" not in todo:
        sys.exit(0)


def run_job(job):
    steps = job.get("steps") or []
    if job.get("mode") == "reset":
        steps = steps[::-1]
    log, ok = [], True
    for i, st in enumerate(steps if isinstance(steps, list) else [], 1):
        try:
            log.append("%d ok: %s" % (i, run_step(st if isinstance(st, dict) else {}, undo=job.get("mode") == "reset")))
        except (StepError, OSError, subprocess.SubprocessError) as e:
            log.append("%d FAILED: %s" % (i, e))
            ok = False
            break
    return {"job": job["id"], "ok": ok, "log": "\n".join(log)[:3900]}


def load_results():
    try:
        return json.loads(RESULTS.read_text())
    except (OSError, ValueError):
        return []


def step(cfg):
    """One round: send, then apply. Returns the seconds to wait."""
    global APPS, APPLOG, WEBLOG, INSPECT_OUT
    try:
        offsets = load_offsets()
        events, new = read_new(offsets)
        pending = load_results()   # results the panel has not confirmed yet
        app_ev, snap = app_events(APPLOG)
        try:
            events += app_ev + web_events(WEBLOG)
        except Exception as e:   # no systemd-resolved: the poll must go on
            events += app_ev
            print("web log failed: %s" % e, flush=True)
        r = call(cfg, "/api/agent/poll", {"state": "on" if is_active() else "off", "users": users(),
                                          "version": VERSION, "events": events, "results": pending,
                                          "applied": applied(), "boot": boot_id(), "name": pc_name(), "inspect": INSPECT_OUT})
        INSPECT_OUT = None   # delivered
        want = r.get("inspect")
        if isinstance(want, dict) and isinstance(want.get("id"), int):
            INSPECT_OUT = inspect(want)
        if snap is not None:
            APPS = snap   # only after the panel got the lines
        APPLOG = bool(r.get("applog"))
        WEBLOG = bool(r.get("weblog"))
        if r.get("token"):   # the panel found a cloned VM: this machine gets its own token (and name) now
            cfg["token"] = r["token"]
            save_cfg(cfg["url"], cfg["token"], cfg["group"])
            print("cloned VM: got a token of its own", flush=True)
            return 2
        if new != offsets:   # only after the panel got them
            OFFSETS.write_text(json.dumps(new))
        if pending:
            RESULTS.unlink(missing_ok=True)
        apply(cfg, r)
        jobs = [j for j in (r.get("jobs") or []) if isinstance(j, dict) and isinstance(j.get("id"), int)]
        if jobs:   # run after the lock is right, keep the results until the next poll delivers them
            AFTER.clear()
            done = [run_job(j) for j in jobs]
            RESULTS.write_text(json.dumps(done))
            if not all(d["ok"] for d in done):
                AFTER.clear()   # a failed job does not reboot the machine
            run_after()
            return 1
        return 1 if INSPECT_OUT else max(2, min(int(r.get("poll", 5)), 60))
    except Exception as e:   # panel unreachable or answered nonsense: keep the lock as it is
        print("poll failed: %s" % e, flush=True)
        return 10


def join_panel(cfg, tries=0):
    """A copy of a template has no token: ask the panel for an identity of its own (retries until the panel answers)."""
    while not cfg.get("token") and cfg.get("join"):
        try:
            register(cfg["url"], cfg["join"], cfg["group"], fresh=True)   # saves the token and drops the key from this machine
            cfg = json.loads(CFG.read_text())
            print("enrolled as a new machine", flush=True)
        except Exception as e:
            print("enrol failed: %s" % e, flush=True)
            if tries and not (tries := tries - 1):
                break
            time.sleep(10 if not tries else 0)
    return cfg


def main():
    cfg = join_panel(json.loads(CFG.read_text()))
    print("agent %s for %s" % (VERSION, cfg["url"]), flush=True)
    while True:
        time.sleep(step(cfg))


if __name__ == "__main__":
    enroll() if len(sys.argv) > 1 and sys.argv[1] == "enroll" else main()
PYEOF
    sed -i "s/@VERSION@/$VERSION/" "$AGENT_PY"
    chmod 700 "$AGENT_PY"
    local py; py=$(command -v python3)
    cat > "$AGENT_UNIT" <<EOF
[Unit]
Description=Network policy panel agent
Wants=network-online.target
After=network-online.target
RefuseManualStop=yes

[Service]
Type=simple
ExecStart=$py $AGENT_PY
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
}

# Settings valid only while the agent environment carries the right token
require_agent() {
    [[ -f $AGENT_JSON && -n ${NETPOLICY_AGENT_TOKEN:-} ]] || die "refused: only the panel agent may use $1"
    python3 -c 'import hmac, json, os, sys
ok = hmac.compare_digest(json.load(open(sys.argv[1]))["token"], os.environ["NETPOLICY_AGENT_TOKEN"])
sys.exit(0 if ok else 1)' "$AGENT_JSON" || die "refused: wrong agent token"
}

# Run by the agent from a copy downloaded from the panel: this script becomes the installed one.
cmd_selfupdate() {
    require_agent _selfupdate
    local self; self=$(readlink -f "${BASH_SOURCE[0]}")
    unprotect_all
    install -m 700 "$self" "$BIN"
    write_agent
    systemctl daemon-reload
    protect_all
    log info "agent updated to $VERSION by the panel"
}

cmd_apply() {
    local want=${1:-} s=$STRICT h=$ALLOW_HOSTS
    require_agent _apply
    if [[ -f $CONF ]]; then source "$CONF"; fi     # keeps PORT and ALLOW_USERS
    STRICT=$s; ALLOW_HOSTS=$h; TLS_PORT=$((PORT + 1))
    case "$want" in
        on)  do_on ;;
        off) do_off ;;
        *)   die "usage: _apply on|off" ;;
    esac
}

# PC name shown in the panel: PCNAME=... skips the question, Enter keeps the current name (or none)
ask_pc_name() {
    local cur n; cur=$(cat "$NAME_FILE" 2>/dev/null || true)
    if [[ -n ${PCNAME:-} ]]; then ( cmd_name "$PCNAME" ) || echo "PC name skipped, set it later with: sudo $NAME name TEXT"; return 0; fi
    [[ -t 0 ]] || return 0
    while true; do
        read -r -p "PC name shown in the panel${cur:+ [$cur]} (Enter to ${cur:+keep}${cur:-skip}): " n || return 0
        [[ -z $n ]] && return 0
        ( cmd_name "$n" ) && return 0
    done
}

cmd_connect() {
    local url=${1:-} key=${2:-} group=${3:-Default}
    [[ -n $url && -n $key ]] || die "usage: sudo $NAME connect <URL> <ENROLL_KEY> [GROUP]"
    url=${url%/}
    [[ $url =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ || $url =~ ^http://(localhost|127\.0\.0\.1)(:[0-9]+)?$ ]] \
        || die "the panel address must look like https://examlock.techlab.lu"
    [[ $group =~ ^[A-Za-z0-9\ _.-]{1,40}$ ]] || die "group: 1-40 letters, digits, space, dot, dash, underscore"
    preflight
    if [[ ! -f $PASS ]]; then
        set_password
    else
        echo "Enter the unlock password to connect this computer to the panel."
        verify_password
    fi
    [[ -f $AGENT_UNIT ]] && allow_stop
    unprotect_all
    make_hidden
    if [[ -n ${TEMPLATE:-} ]]; then rm -f "$NAME_FILE"; else ask_pc_name; fi   # a template's PC name would be copied to every clone
    local self; self=$(readlink -f "${BASH_SOURCE[0]}")
    [[ $self == "$BIN" ]] || install -m 700 "$self" "$BIN"
    write_agent
    if ! NETPOLICY_TEMPLATE=${TEMPLATE:-} NETPOLICY_ENROLL_KEY=$key python3 "$AGENT_PY" enroll "$url" "$group"; then
        rm -f "$AGENT_PY" "$AGENT_UNIT" "$AGENT_JSON"
        protect_all; forbid_stop
        die "could not connect to the panel"
    fi
    chmod 600 "$AGENT_JSON"
    rm -f "$AGENT_OFFSETS" "$HIDDEN/agent-results.json" "$HIDDEN/agent-update.sh"   # nothing of the old agent's state stays
    protect_all
    allow_stop                                  # the unit refuses restarts until this drop-in exists
    systemctl enable "$NAME-agent" >/dev/null 2>&1
    if [[ -n ${TEMPLATE:-} ]]; then
        systemctl stop "$NAME-agent" >/dev/null 2>&1 || true   # the template must not enrol itself before it is exported
    else
        systemctl restart "$NAME-agent"
    fi
    forbid_stop
    if [[ -n ${TEMPLATE:-} ]]; then
        log info "template for $url, group $group: every copy enrols itself on first boot"
        echo "Template ready. Shut this VM down and export it now: each copy connects to \"$group\" with an identity of its own on first boot."
        echo "If this VM was connected before, delete its old row in the panel."
        return 0
    fi
    log info "connected to panel $url, group $group (user: ${SUDO_USER:-root})"
    echo "Connected to $url as group \"$group\"."
    echo "The panel switches the lock on and off from now on. Check with: sudo $NAME status"
}

cmd_disconnect() {
    [[ -f $AGENT_JSON ]] || { echo "Not connected to a panel."; return 0; }
    verify_password
    allow_stop
    systemctl disable --now "$NAME-agent" >/dev/null 2>&1 || true
    unprotect_all
    rm -f "$AGENT_PY" "$AGENT_JSON" "$AGENT_OFFSETS" "$AGENT_UNIT"
    forbid_stop
    protect_all
    log info "disconnected from the panel (user: ${SUDO_USER:-root})"
    echo "Disconnected. The lock stays as it is; use: sudo $NAME on | off"
}

cmd_passwd() {
    if [[ -f $PASS ]]; then
        echo "Enter the current password first."
        verify_password
    fi
    set_password
}

cmd_name() {
    [[ -d $HIDDEN ]] || die "not installed yet: run  sudo ./$NAME.sh connect URL KEY  first"
    if [[ $# -eq 0 ]]; then
        echo "PC name: $(cat "$NAME_FILE" 2>/dev/null || true)"; return 0
    fi
    local text=$*
    if [[ $text == --clear ]]; then
        rm -f "$NAME_FILE"; echo "PC name cleared. The panel keeps the name it has until you rename it there."; return 0
    fi
    [[ ${#text} -le 40 && $text =~ ^[^\<\>[:cntrl:]]+$ ]] || die "name: 1-40 characters, no < > or control characters"
    ( umask 077; printf '%s' "$text" > "$NAME_FILE" )
    echo "PC name set to \"$text\". The panel shows it within a few seconds (needs the panel connection)."
    log info "PC name set to $text (user: ${SUDO_USER:-root})"
}

cmd_menu() {
    [[ -t 0 ]] || die "the menu needs a terminal"
    local c n
    while true; do
        echo; echo "== $NAME =="
        echo " 1) Status"
        echo " 2) Set PC name (now: \"$(cat "$NAME_FILE" 2>/dev/null || true)\")"
        echo " 3) Clear PC name"
        echo " q) Quit"
        read -r -p "> " c || return 0
        case $c in
            1) cmd_status ;;
            2) read -r -p "PC name (shown in the panel): " n; [[ -n $n ]] && { cmd_name "$n" || true; } ;;
            3) cmd_name --clear ;;
            q|Q|"") return 0 ;;
        esac
    done
}

cmd_status() {
    if systemctl is-active --quiet "$NAME" 2>/dev/null; then
        echo "Exam lock: ON  (STRICT=$STRICT, port $PORT)"
    else
        echo "Exam lock: OFF"
    fi
    echo "Guard:     $(systemctl is-active "$NAME-guard.timer" 2>/dev/null || true)"
    if [[ -f $PASS ]]; then echo "Password:  set"; else echo "Password:  not set"; fi
    if [[ -f $AGENT_JSON ]]; then
        python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print("Panel:     %s  (group %s)" % (d["url"], d["group"]))' "$AGENT_JSON" 2>/dev/null \
            || echo "Panel:     connected (settings unreadable)"
        echo "Agent:     $(systemctl is-active "$NAME-agent" 2>/dev/null || true)"
    else
        echo "Panel:     not connected (local mode)"
    fi
    echo; echo "--- IPv4 nat";    iptables -w -t nat -S $CHAIN 2>/dev/null || echo "(none)"
    echo; echo "--- IPv4 filter"; iptables -w -S $CHAIN 2>/dev/null || echo "(none)"
    if have_v6; then echo; echo "--- IPv6 filter"; ip6tables -w -S $CHAIN 2>/dev/null || echo "(none)"; fi
    echo; echo "--- Last blocked attempts and tampering"
    journalctl -t "$NAME" -u "$NAME" --no-pager -o short -n 300 2>/dev/null \
        | grep -E 'blocked|guard:|wrong unlock|turned o' | tail -n 20 || echo "(none)"
}

[[ $EUID -eq 0 ]] || die "run it with sudo:  sudo $0 ${1:-on}"

case "${1:-}" in
    on)          cmd_on ;;
    off)         cmd_off ;;
    status)      cmd_status ;;
    passwd)      cmd_passwd ;;
    connect)     shift; cmd_connect "$@" ;;
    disconnect)  cmd_disconnect ;;
    name)        shift; cmd_name "$@" ;;
    menu)        cmd_menu ;;
    _apply)      cmd_apply "${2:-}" ;;
    _selfupdate) cmd_selfupdate ;;
    _prestart)   prestart ;;
    _rules-down) # only allowed while systemd is stopping the lock, use "off" otherwise
                 [[ $(systemctl is-active "$NAME" 2>/dev/null) == active ]] \
                     && die "refused, use: sudo $NAME off"
                 rules_down ;;
    _guard)      guard ;;
    *) echo "Usage: sudo $0 on | off | status | passwd | connect URL KEY [GROUP] | disconnect | name [TEXT] | menu"; exit 1 ;;
esac
