# Plan: exam lock control panel (netpolicy)

Build a web control panel for the netpolicy exam lock, deploy it on techlab.lu,
and connect the Linux lock (`netpolicy.sh`) and the Windows watcher
(`windows/ExamLock.ps1`) to it.

Read `README.md`, `netpolicy.sh`, `install.sh` and `windows/ExamLock.ps1` first.
Everything below builds on them. Keep the existing local mode working: a machine
that is not connected to a panel behaves exactly as today.

## Goal

The teacher opens the panel in a browser (on the school PC, phone, anywhere),
logs in, and:

- sees every room or class (a "group") with its machines: online/offline,
  lock on/off, logged-in user(s), number of attempts since the lock went on
- switches the lock on or off per group with one big toggle (plus "all on" and
  "all off"), sets STRICT mode and allowed sites per group
- watches attempts arrive live: "313USER04 · searched 'python list sort' on
  www.google.com · 10:32", plus tampering and wrong passwords
- moves machines between groups, removes old machines, exports the log as CSV,
  clears the log

The machines connect out to the panel (pull model, works through NAT and
school networks). The panel never connects in to a machine.

## Why not on the teacher's school PC

The teacher has no admin rights on LAM PCs and can only write to H:. A server
there would be blocked by Windows Firewall for incoming connections, and school
networks often keep client PCs apart. So the panel runs on techlab.lu and the
teacher just opens it in a browser.

## Architecture

```
student Linux VM                       techlab.lu                    teacher
netpolicy.service  (lock + page) ─┐
netpolicy-agent.service (root) ───┼── HTTPS poll every 5 s ──►  panel (Docker)  ◄── browser
Windows PC: ExamLock.ps1 ─────────┘    (state + new events)       SQLite
```

- Repo layout: add `server/` (panel) and `docs/` (this file). Keep the
  one-file installer approach for the client.
- Panel: Python 3.12, FastAPI + uvicorn, SQLite, one static HTML/JS page
  (no build step, no external CDN). Docker Compose, data in a named volume.

## Panel (server/)

Files: `server/app.py`, `server/static/index.html`, `server/requirements.txt`,
`server/Dockerfile`, `server/docker-compose.yml`, `server/.env.example`,
`server/README.md`.

### Configuration (.env)

- `ADMIN_PASSWORD` (min. 8 chars) for the teacher login
- `ENROLL_KEY` (min. 12 chars) that machines need to register
- `SESSION_SECRET` (random, so logins survive restarts)
- `DB_PATH=/data/examlock.db`
- Refuse to start if the first two are missing or too short.

### Data model (SQLite, WAL)

- `groups(name PK, lock INT, strict INT, allow_hosts TEXT, lock_since REAL, updated REAL)`
- `machines(id PK, hostname, os, grp, token_hash UNIQUE, created, last_seen, state, users, ip, version)`
  unique on (hostname, os); re-enrolling the same hostname replaces the token
- `events(id PK, machine_id, t REAL, kind, text)`, kind in
  `attempt | tamper | state | info`

### Agent API (bearer token, JSON)

- `POST /api/agent/enroll` `{key, hostname, os: linux|windows, group}`
  → `{id, token}`. Check key with `hmac.compare_digest`. Store only
  `sha256(token)`. Create the group if missing (lock off).
- `POST /api/agent/poll` `{state: on|off, users, version, events: [{t, kind, text}]}`
  → `{lock: bool, strict: bool, allow_hosts: "a.lu b.lu", poll: 5}`.
  Update last_seen/state/users/ip. Insert events (max 500 per call,
  text max 300 chars, accept a single object as well as a list because
  PowerShell 5.1 unwraps one-element arrays). Use the client time `t` if it is
  within one day of now, else server time.
- Validate everything: hostname `^[A-Za-z0-9.-]{1,63}$`, group
  `^[A-Za-z0-9 _.-]{1,40}$`, allow_hosts only `^[A-Za-z0-9. -]*$`
  (this value ends up in a root shell on the clients, see "Security").

### Teacher API (session cookie)

- `POST /api/login {password}` → signed cookie (HMAC, expiry 12 h, HttpOnly,
  Secure, SameSite=Strict). After 5 failed logins from one IP block it 60 s.
- `POST /api/logout`
- `GET /api/overview?after=<event id>` → groups, machines (online = last_seen
  < 20 s), attempt count per machine since its group's `lock_since`, new events
  (joined with hostname and group), server time
- `POST /api/groups/{name}` `{lock?, strict?, allow_hosts?}` (upsert; setting
  lock on sets `lock_since = now`)
- `POST /api/groups/all` `{lock}` for all on / all off
- `DELETE /api/groups/{name}` only when empty
- `POST /api/machines/{id}` `{group}`, `DELETE /api/machines/{id}`
- `GET /api/events.csv`, `POST /api/events/clear` (optionally per group)
- `GET /healthz`
- All teacher endpoints require JSON bodies (simple CSRF protection together
  with SameSite=Strict).

### Dashboard (static/index.html)

- Login screen, then one page that polls `/api/overview` every 2 s.
- Same look as the student warning page: dark purple, yellow accents, pixel
  touches (hazard stripe, small pixel robot in the header), but readable:
  system-ui for text, monospace for machine names. Works on a phone.
- One card per group: name, big ON/OFF toggle, STRICT checkbox, "allowed
  sites" field (save on Enter/blur), machine tiles (green = online + lock off,
  red = online + locked, grey = offline, small badge with attempt count,
  Linux/Windows icon, user name on hover). Click a tile to move it or remove it.
- Header: "All on", "All off", "Sound" toggle (default off: a short 8-bit beep
  in the panel on each new attempt), "Export CSV", "Clear log", logout.
- Live feed on the side: newest first, new attempts flash once.
- Empty state explains how to connect machines and shows the exact commands
  (with the panel URL filled in, enroll key hidden behind "show").

### Docker

- `python:3.12-slim`, non-root user, `/data` volume,
  `uvicorn app:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips '*'`
- Compose publishes `127.0.0.1:8095:8000` only; HTTPS comes from the existing
  reverse proxy on the techlab server.

## Linux client changes (netpolicy.sh)

### New commands

- `sudo netpolicy connect <URL> <ENROLL_KEY> [GROUP]`
  - asks for the unlock password (sets it if none exists yet; if already
    connected, verifies it)
  - installs the command and hidden folder, enrolls as root, writes
    `/var/lib/.netpolicy/agent.json` `{url, token, group}` (mode 600)
  - writes `/var/lib/.netpolicy/agent.py` and `netpolicy-agent.service`, starts it
- `sudo netpolicy disconnect` (password) stops and removes the agent; the lock
  state stays as it is
- `install.sh`: if `SERVER`, `KEY` (and optional `GROUP`) are set, run
  `connect` instead of `on`. One-liner:
  `sudo SERVER=https://examlock.techlab.lu KEY=... GROUP=313 bash -c "$(wget -qO- .../install.sh)"`

### Refactor

- Split `cmd_on` into password handling + `do_on` (the actual work), and
  `cmd_off` into password handling + `do_off`.
- New internal command `_apply on|off`: runs `do_on`/`do_off` without asking
  for the password. Only allowed when the environment variable
  `NETPOLICY_AGENT_TOKEN` equals the token in `agent.json` (the agent sets it).
- `do_off` must not remove the agent, its unit or `agent.json`/`agent.py`, and
  keeps them write-protected.
- `cmd_off` when connected: still works with the password, but print that the
  panel will switch it on again if the group is still locked.
- `status`: show the panel URL, group and whether the agent is running.

### Events (the agent sends them)

- `log()` takes a kind: `log tamper "guard: ..."`, `log tamper "wrong unlock
  password ..."`, `log state "lock turned on ..."`. Besides `logger`, append
  `epoch<TAB>kind<TAB>text` to `/var/lib/.netpolicy/events.tsv`.
- `server.py` (page server) appends attempts to `$RUN/events.tsv`
  (`/run/netpolicy/events.tsv`), same format. It cannot send them itself: it
  runs as a DynamicUser, and the lock's own firewall blocks every non-root
  user from the internet.

### agent.py (root, stdlib only)

- Loop: read new complete lines from both events files (remember inode +
  offset per file in `agent-offsets.json`; reset when the inode changes or the
  file got shorter, because `/run/netpolicy` is recreated on every restart),
  POST `/api/agent/poll`, advance the offsets only after a successful POST.
- Desired lock on: if the lock is not active, or STRICT / ALLOW_HOSTS in
  `/var/lib/.netpolicy/config` differ from the panel, run
  `netpolicy _apply on` with `STRICT`, `ALLOW_HOSTS`, `NETPOLICY_AGENT_TOKEN`
  in the environment, stdin from /dev/null.
- Desired lock off and active: `netpolicy _apply off`.
- Panel unreachable: change nothing (fail-safe), retry every 10 s.
- Report logged-in users (`who`), hostname, version.

### Agent unit

`netpolicy-agent.service`: root, `Restart=always`, `RestartSec=5`,
`After/Wants=network-online.target`, `RefuseManualStop=yes`, enabled at boot.
Add it to `allow_stop`/`forbid_stop`. The guard starts it if `agent.json`
exists and it is not running. Add `agent.py`, `agent.json` and the unit to
`protected_files` (chattr +i), and unprotect before rewriting.

### Security

- **Validate the settings before use**: `ALLOW_HOSTS` must match
  `^[A-Za-z0-9. -]*$`, `STRICT` must be 0 or 1, `PORT` digits only. They are
  written into `/var/lib/.netpolicy/config`, which is `source`d by root.
  Validate in the panel AND in `netpolicy.sh`.
- The agent's HTTPS goes out as root, so the lock's own firewall lets it
  through. Use the normal system CA store (techlab.lu needs a valid
  certificate; the lock's own exam CA is only used locally).
- Never log or send the unlock password; the enroll key only travels during
  `connect`.

## Windows client changes (windows/)

- `ExamLock.ps1`: new parameters `-Server`, `-Key`, `-Group`. Without them:
  behaves as today.
- With a server: enroll once per user (token in
  `%LOCALAPPDATA%\ExamLock\agent.json`), then poll every 5 s inside the existing
  700 ms loop. Only close browsers while the panel says lock on; when it says
  off, close the lock page and idle. No time limit in panel mode (runs until
  log off or Stop-ExamLock).
- Send attempts as events (`attempt`, "Google Chrome opened"), plus
  `state` events for start/stop.
- Use only cmdlets (`Invoke-RestMethod`, `ConvertTo-Json -InputObject`,
  `-Compress`) so it also works in Constrained Language Mode; wrap the TLS 1.2
  setting in try/catch.
- `Start-ExamLock.cmd`: `SERVER`, `KEY`, `GROUP` variables at the top.

## Deployment on techlab.lu

1. Find out how the techlab server serves sites today (Caddy, nginx, Traefik?)
   and which subdomains exist (Cyberlab staging, roby.techlab.lu).
2. Use `examlock.techlab.lu` unless David picks another name; check that DNS
   points to the server, add the reverse proxy entry with HTTPS.
3. Clone the repo on the server, create `server/.env` with strong random values
   (show David the admin password and enroll key once, do not commit them).
4. `docker compose up -d --build`, check `/healthz` from outside.

## Lessons from building the client (do not repeat these bugs)

- `wget ... | sudo bash` hangs on Ubuntu with sudo-rs: sudo does not pass the
  keyboard to a piped script. Use `sudo bash -c "$(wget -qO- URL)"`.
- Files are protected with `chattr +i`: always `unprotect` before writing,
  `protect` after.
- `systemctl stop` is refused (`RefuseManualStop=yes`); the script lifts it
  with a drop-in in `/run/systemd/system/<unit>.d/zz-unlock.conf`
  (`allow_stop` / `forbid_stop`).
- The page server runs as a DynamicUser that owns `/run/netpolicy` (mode 0700);
  root copies files in during `_prestart` and `chown --reference`.
- https interception works with a per-machine root CA (system store, Firefox
  `Certificates.Install` from `/etc/firefox/policies/`, Chrome `CACertificates`
  policy). Chrome does not merge `CACertificates` from several policy files.
- JavaScript in the warning page: watch for duplicate `const` names, one
  error stops the whole page script.
- Test with a non-root user: root traffic is never redirected.

## Test plan

1. Panel: `pytest` for the API (enroll with wrong/right key, poll with
   bad token, events stored, group toggle, input validation rejects
   `$(reboot)` in allow_hosts and group names). Screenshot the dashboard with
   Playwright (desktop and phone width) and look at it.
2. Ubuntu VM: `connect` → machine appears in the panel; toggle the group on →
   lock active within 5 s; open chatgpt.com and search on Google as the student
   → attempts appear live with the search words; toggle off → lock gone within
   5 s; `sudo iptables -F` → guard repairs it and a tamper event appears;
   reboot → agent and lock come back in the right state; stop the panel →
   machine keeps its current state.
3. Windows PC: start with SERVER/KEY/GROUP → PC appears; panel on → browsers
   close with the warning page; panel off → browsers work.
4. Update README (panel section, connect/disconnect, one-liners) and push.

## Done when

- Panel live at https://examlock.techlab.lu (or the chosen name) with login
- Linux and Windows machines connect, switch on/off from the panel within 5 s,
  and their attempts show up live
- Local mode without a panel still works as before
- README and this plan updated with anything that changed

## Status (11.12.2026)

Built: panel (`server/`, 14 pytest), Linux agent + `connect`/`disconnect`/`_apply`
(`tests/test_agent.py`, `tests/test_shell.sh`), Windows panel mode (`ExamLock.ps1`, parsed
and its panel functions run against the real panel with PowerShell 7 on Linux).

Changed from the plan:
- The compose file also joins the external `techlab-web` network (alias `examlock-web`):
  Caddy runs in a container and cannot reach `127.0.0.1:8095` on the host.
- Group names `all`, `.` and `..` are refused (URL clashes).
- `_apply` re-reads `PORT` and `ALLOW_USERS` from the existing config, so a toggle from
  the panel does not reset them.
- `connect` always asks for the unlock password when one exists, not only when connected.

Not yet run (needs real machines): Ubuntu VM test (plan test 2), Windows PC test (test 3),
deployment on techlab.lu.
