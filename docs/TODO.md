# TODO

## Done
- Ubuntu notification when the lock turns on or off: per-group `NOTIFY` checkbox in the panel
  (default off). The root agent sends a fixed-text `notify-send` to every logged-in desktop user
  (uid >= 1000) only when the lock really changes. Needs `libnotify-bin` (default on Ubuntu desktops);
  skipped silently if missing. Not yet checked on a real VM.
- Windows: same `NOTIFY` setting; `ExamLock.ps1` shows a `msg.exe` popup on lock change
  (works on Windows Pro/Education, shows nothing on Home).

## Windows: decided (owner, 12.12.)
No Windows Firewall rules: the school PCs give no access to the firewall. `ExamLock.ps1` stays a
light script without admin rights, connected to the panel (lock on/off, attempts, notify). It
closes browsers while the lock is on; it does not block the network.

Not possible there, so not built:
- Network block and the allowed-sites exception list (`allow_hosts`, `strict`): both need firewall rules.
- Not bypass-proof: Task Manager or a browser outside the list can still be used.

Open idea, only if the teacher wants it: let the script close a browser window when its tab is not on
an allowed site (needs reading the window title; fragile).
