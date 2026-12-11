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
