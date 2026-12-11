# TODO

## Ubuntu notification when exam mode is on (switchable)

Goal: the student on the VM sees a desktop notification ("Exam mode is on") when the
lock turns on (and optionally off). The teacher decides per group whether it is shown.

Plan:
- Panel: new group setting `notify` (bool, default off), a checkbox on the group card;
  the poll answer carries it next to `strict` and `allow_hosts`.
- Agent (root): when the lock changes state and `notify` is on, send the notification to every
  logged-in graphical user: `runuser -u <user> -- env DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/<uid>/bus
  notify-send -u critical "Exam mode" "..."` (users from `loginctl list-sessions`, only uid >= 1000).
  Needs `libnotify-bin` (present on Ubuntu/Mint desktops); skip silently if missing.
- Text fixed in the script (de/fr/en), no free text from the panel (nothing to inject).
- Test: unit test with a stub `runuser`; then real check on the VM.

## Windows: light script, internet blocking only, connected to the panel

Today `windows/ExamLock.ps1` already connects to the panel, needs no admin rights and closes
browser windows. It does not block the network. A real block needs Windows Firewall rules
(`netsh advfirewall` outbound block for tcp 80/443 except allowed hosts), which needs admin.
Options to decide with the teacher:
1. Keep the browser closer (no admin, easy bypass with Task Manager or a non-listed browser).
2. One-time admin install (IT) of a small scheduled task running as SYSTEM that polls the panel and
   adds/removes the firewall rules; student users cannot stop it. Same API as the Linux agent
   (poll/enroll), no job runner needed.
Open question: can IT install a SYSTEM task on the LAM PCs? If not, only option 1 is possible.

### Decided direction (owner, 11.12.): block the network like on Ubuntu, with the exceptions field

The Windows lock should block the network (not only close browsers) and honour the group's
"allowed sites" list from the panel, like `ALLOW_HOSTS` on Linux. Same panel settings
(`lock`, `strict`, `allow_hosts`), same poll API.

Plan:
- A SYSTEM scheduled task (one-time admin install by IT) polls the panel and manages Windows
  Firewall rules (`New-NetFirewallRule`/`netsh advfirewall`, rule group "ExamLock"): block
  outbound tcp 80/443 (and udp 443 for QUIC) for non-admin users, allow rules for the IPs
  resolved from `allow_hosts` (re-resolved at each poll; CDN sites may change IPs), keep DNS
  and the panel host reachable. STRICT = block all other outbound ports except DNS and the
  local network, like Linux.
- Lock off or panel unreachable at start: remove the rules / keep the current state (same
  fail-safe as Linux). Remove the rules again on uninstall.
- Keep the user-session `ExamLock.ps1` for the warning page and attempt events (a blocked
  connection cannot show the page by itself): it can send "tried to open" events when
  browsers start.
- Limit: firewall rules filter by IP, so allowed sites that share IPs with others (CDNs) leak
  or break; hostnames cannot be matched. Same limit exists on Linux.
- Needs from IT: permission to run a SYSTEM task and to change firewall rules on the exam PCs.
