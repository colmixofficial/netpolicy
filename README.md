# netpolicy

Exam lock for Ubuntu and Linux Mint computer rooms.

While it is on, students cannot browse the web. Every attempt shows a pixel-art
"Do not try to cheat" page with an 8-bit alarm that gets harder with each try.
`sudo apt update` and `sudo apt install` keep working.

## Install and turn on

```bash
wget -qO- https://raw.githubusercontent.com/colmixofficial/netpolicy/main/install.sh | sudo bash
```

The first run asks you to choose an unlock password.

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

## What it does

| Part | Where |
|---|---|
| Settings, password hash, warning page | `/var/lib/.netpolicy/` (hidden, root only) |
| Command | `/usr/local/sbin/netpolicy` |
| Lock + warning page server | `netpolicy.service` (`systemctl stop` is refused) |
| Repair check every 15 s | `netpolicy-guard.timer` |
| Browser start page | Firefox and Chrome/Chromium policies |

- HTTP (port 80) from student accounts is redirected to the local warning page.
- HTTPS (port 443) and QUIC from student accounts are refused.
- `root` and `_apt` keep access, so apt and snap updates work.
- The password is stored only as a salted PBKDF2 hash.
- The lock's files are write-protected with `chattr +i`.

## Limits

- Sites that only allow HTTPS (Google, ChatGPT, ...) show a connection error
  instead of the warning page. They are still blocked.
- Someone with full `sudo` rights can still get around it with enough effort.
  It stops the quick tricks. For a hard lock, block at the network.
- Downloads without sudo (`pip install --user`, `git clone`) are blocked too.
