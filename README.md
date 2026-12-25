# cowrie-digest

[![ci](https://github.com/W0nIE/cowrie-digest/actions/workflows/ci.yml/badge.svg)](https://github.com/W0nIE/cowrie-digest/actions/workflows/ci.yml)

🍯 Your Cowrie honeypot → 📱 your phone. Daily report at 09:00, instant
alerts when someone gets in. Pure Python 3 stdlib — zero dependencies.
Delivers via **ntfy.sh** or **Telegram**.

> **No honeypot yet?** [docs/HONEYPOT-GUIDE.md](docs/HONEYPOT-GUIDE.md) —
> from empty VPS to working trap, step by step, caveman-simple.

```mermaid
flowchart LR
    C["🍯 Cowrie<br/>cowrie.json"] --> D["digest.py"]
    D -->|"09:00 daily report"| P["📱 ntfy /<br/>Telegram"]
    D -->|"every 5 min:<br/>break-in? malware?"| P

    style C fill:#fff8e1,stroke:#f9a825
    style P fill:#e3f2fd,stroke:#1565c0
```

## What lands on your phone

**Why:** watching logs by hand = boring, you'll quit in a week. The phone watches for you.

```
🍯 Cowrie digest [srv04] — last 24h

Connections:       312
Failed logins:     1042
Successful logins: 6
Commands run:      89
Files downloaded:  2

Top attackers:
     58x  ip-9f4a2c81e7b3
     41x  ip-2b77c0d4a1f9
```

Plus instant alerts: **someone got a shell** 🚨 or **malware captured** 🦠 —
one consolidated message per run, so a bot storm can't flood your phone.

## Install (2 minutes)

**Why:** honeypot without alerts is a black box. This opens it.

Needs: running Cowrie with `cowrie.json`, Python 3.8+, root.

```bash
git clone https://github.com/W0nIE/cowrie-digest.git
cd cowrie-digest
sudo ./install.sh
sudoedit /opt/cowrie/ops/01-digest/config.env    # pick channel + topic
sudo /opt/cowrie/ops/01-digest/digest.py --digest  # ✅ phone beeps
```

Channel setup (ntfy = easiest, no account):
[docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Config

**Why:** one file, five variables — the whole setup.

One file: `/opt/cowrie/ops/01-digest/config.env` (mode 0600).

| Variable | Meaning |
|---|---|
| `CHANNEL` | `ntfy` or `telegram` |
| `NTFY_TOPIC` | your secret ntfy topic |
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | if Telegram |
| `SENSOR_NAME` | label in reports (many honeypots? name them) |
| `DIGEST_HOURS` | report window, default 24 |

## Test / Uninstall

**Why:** test proves it works without a live honeypot. Uninstall leaves zero traces.

```bash
./test.sh           # offline test on a fake attack log — no Cowrie needed
sudo ./uninstall.sh # removes cron + module, touches nothing else
```

## Modules in this repo

**Why:** the honeypot grew beyond one script — each module is self-contained
(own install/uninstall/test), pick what you need.

| Module | Where | What it does |
|--------|-------|--------------|
| **01 digest** | repo root | Daily report + instant alerts (this README) |
| **07 auth-realism** | [07-auth-realism/](07-auth-realism/) | Realistic Weak-Enterprise Cowrie auth — filters Mirai noise, keeps targeted attackers |

Task board (what's next): [project «cowrie-digest — Tasks»](https://github.com/users/W0nIE/projects/2).

## Repo layout

```
digest.py, install.sh, test.sh …   # module 01 (digest) — lives at root
lib/pseudo.py                      # IP pseudonymization (HMAC) shared by modules
07-auth-realism/                   # module 07 (realistic auth)
scripts/secret_guard.sh            # CI: blocks credential/key/IP leaks in PRs
docs/                              # guides (see below)
tests/fixtures/                    # fake attack log for offline tests
.github/workflows/ci.yml           # CI: tests + lint + leak guard on every push/PR
```

## Privacy & compliance

**Why:** attacker IPs are personal data (GDPR / 152-ФЗ). Our rule: **raw data
never leaves your server** — only pseudonyms (`ip-9f4a2c81e7b3`) and file
hashes go out.

- [docs/PII-PROCESSING.md](docs/PII-PROCESSING.md) — plain-language policy + data-flow diagram
- [docs/PSEUDONYMIZATION.md](docs/PSEUDONYMIZATION.md) — how the HMAC layer works, key rotation, reverse lookup

## License

**Why:** MIT — take it, change it, no asking.

MIT — see [LICENSE](LICENSE).
