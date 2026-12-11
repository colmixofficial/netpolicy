# Exam lock control panel

Web panel for the netpolicy exam lock: the teacher switches the lock per group,
sees the machines and watches attempts live. Machines connect out to the panel
(poll every 5 s), so it works through NAT and school networks.

Python 3.12, FastAPI, SQLite (WAL), one static page. No build step.

## Run

```bash
cp .env.example .env     # set ADMIN_PASSWORD (8+), ENROLL_KEY (12+), SESSION_SECRET
docker compose up -d --build
curl http://127.0.0.1:8095/healthz
```

The panel refuses to start with a missing or short `ADMIN_PASSWORD` / `ENROLL_KEY`.
Data lives in the `examlock-data` volume. The compose file publishes `127.0.0.1:8095`
only and joins the `techlab-web` network (alias `examlock-web`) for the HTTPS reverse
proxy; see `caddy/examlock.caddy.example`. Without that network, remove the
`techlab-web` lines.

## Tests

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q tests ../tests
bash ../tests/test_shell.sh
```

`../tests/test_agent.py` runs the Linux agent (extracted from `netpolicy.sh`) against
the real panel with a fake lock.

## API

Agent (bearer token): `POST /api/agent/enroll`, `POST /api/agent/poll`.
Teacher (session cookie, JSON bodies only): `/api/login`, `/api/logout`, `/api/overview`,
`/api/groups/{name}`, `/api/groups/all`, `/api/machines/{id}`, `/api/events.csv`,
`/api/events/clear`, `/api/enroll-key`. `GET /healthz` for monitoring.

Give every machine (also cloned VMs) its own hostname before `connect`: machines are
identified by hostname + OS, so a second machine with the same name takes over the
first one's token and the first stops following the panel.

A machine that was removed in the panel gets 401 and keeps its current lock state;
connect it again (`sudo netpolicy connect ...`, or restart the Windows lock) to enrol anew.
