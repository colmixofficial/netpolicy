# netpolicy

Exam lock for Ubuntu and Linux Mint computer rooms.

While it is on, students can open the browser as usual, but the first search or
website sets off the trap: a pixel-art "Do not try to cheat" page with an 8-bit
alarm that gets harder with each try, showing what they searched for.
`sudo apt update` and `sudo apt install` keep working.

## Install and turn on

```bash
sudo bash -c "$(wget -qO- https://raw.githubusercontent.com/colmixofficial/netpolicy/main/install.sh)"
```

The first run asks you to choose an unlock password.
Do not use `wget ... | sudo bash`: newer sudo versions do not pass the keyboard
through to a piped script, so the password prompt hangs.

Or with git:

```bash
git clone https://github.com/colmixofficial/netpolicy.git
sudo bash netpolicy/netpolicy.sh on
```

## Use

```bash
sudo netpolicy on        # lock on, stays on after a reboot
sudo netpolicy status    # state, blocked attempts, tampering
sudo netpolicy off       # asks for the password
sudo netpolicy passwd    # change the password
```

Options:

```bash
sudo STRICT=1 netpolicy on                       # block every other outgoing port too
sudo ALLOW_HOSTS="academy.lam.lu" netpolicy on   # keep some sites reachable
```

## Control panel (optional)

A web panel (`server/`, see `server/README.md`) lets the teacher switch the lock per
room from any browser, see which machines are online and watch attempts live
(who, what they searched, when). Machines connect out to the panel every 5 s.
Without a panel everything works as described above.

```bash
# on every Linux machine (the first run asks for an unlock password)
sudo SERVER=https://examlock.techlab.lu KEY=<enroll key> GROUP=313 bash -c "$(wget -qO- https://raw.githubusercontent.com/colmixofficial/netpolicy/main/install.sh)"

sudo netpolicy connect https://examlock.techlab.lu <enroll key> 313   # the same, from an installed copy
sudo netpolicy disconnect                                             # back to local mode (password)
```

- `connect` installs `netpolicy-agent.service` (root, stops are refused, the guard
  restarts it). The panel then turns the lock on and off; `sudo netpolicy off` still
  works with the password, but the panel switches it on again if its group is locked.
- The panel being unreachable never changes the lock: it stays as it is.
- NOTIFY is a per-group checkbox (default off). When the lock really changes, users on the machine see a short fixed message: `notify-send` on Ubuntu (needs `libnotify-bin`), `msg.exe` on Windows Pro/Education.
- STRICT and allowed sites are set per group in the panel. Both are checked in the
  panel and again in the script before they are written to a root-sourced file.
- Windows: set `SERVER`, `KEY`, `GROUP` at the top of `Start-ExamLock.cmd`. The lock
  then runs until log off or `Stop-ExamLock.cmd` and closes browsers only while the
  panel says "on".

### Exam setups (prepare the VMs from the panel)

In the panel, **Setups** lets you build a named list of steps and apply it to a whole
group. Each VM runs the steps as root through its agent and reports ok/failed per VM.
Needs the agent from this version: run `sudo netpolicy connect ...` again on each VM.

Step types (no free shell on purpose): create folder, write file (content, owner, mode),
delete file/folder, create/delete group, create/delete user (password, extra groups).

- Steps run top to bottom and stop at the first error on a VM. Applying twice is safe.
- **Reset** removes what the setup created (folders, files, users, groups) including
  their content. Delete steps are not undone.
- Paths must be below `/home /srv /opt /mnt /media /tmp /exam /data`. Users cannot be put
  into `sudo`, `adm`, `docker` and similar groups, and system users/groups (uid/gid under
  1000) are never touched. Rules are checked in the panel and again on the VM; symlinks
  planted by students are not followed.
- Offline VMs run the job when they next connect. Windows PCs are skipped.
- The panel can now change every connected Linux VM as root: use a long admin password
  and keep the enroll key private.

## What it does

| Part | Where |
|---|---|
| Settings, password hash, warning page | `/var/lib/.netpolicy/` (hidden, root only) |
| Command | `/usr/local/sbin/netpolicy` |
| Lock + warning page server | `netpolicy.service` (`systemctl stop` is refused) |
| Repair check every 15 s | `netpolicy-guard.timer` |
| Panel agent (only when connected) | `netpolicy-agent.service`, `agent.py` + `agent.json` in the hidden folder |
| Browser settings (certificate, sound allowed) | Firefox and Chrome/Chromium policies |

- HTTP and HTTPS (ports 80 and 443) from student accounts are redirected to the
  local warning page. QUIC is refused, so browsers fall back to normal HTTPS.
- `root` and `_apt` keep access, so apt and snap updates work.
- The password is stored only as a salted PBKDF2 hash.
- The lock's files are write-protected with `chattr +i`.

## Limits

- For https sites each machine creates its own root certificate (key root-only,
  in the hidden folder) and the browsers trust it while the lock is on. That is
  how the warning page can answer under any https address. `off` removes the trust.
- Someone with full `sudo` rights can still get around it with enough effort.
  It stops the quick tricks. For a hard lock, block at the network.
- Downloads without sudo (`pip install --user`, `git clone`) are blocked too.

## Windows version (harmless, no admin rights)

For school PCs where nothing can be installed. Folder `windows/`:

| File | What it does |
|---|---|
| `Start-ExamLock.cmd` | Starts the lock for the logged-in user (default 120 minutes, `Start-ExamLock.cmd 90` for 90) |
| `Stop-ExamLock.cmd` | Stops it |
| `ExamLock.ps1` | The watcher, runs hidden in the background |
| `page/index.html` | The same warning page |

While it runs, every browser window that opens (Edge, Chrome, Firefox, Opera,
Brave, ...) is closed at once and the warning page appears full screen with the
alarm. The student closes it with Alt+F4 and gets back to work.

- Runs only in the student's own session, needs no admin rights, changes no settings.
- Stops by itself after the exam time or at log off.
- Attempts are logged in `%LOCALAPPDATA%\ExamLock\attempts.log`. Set `LOGDIR` in
  `Start-ExamLock.cmd` to also collect a log per PC in a shared folder.
- It is a deterrent: a student can end it in Task Manager. It does not block
  the internet itself, only the browsers.
