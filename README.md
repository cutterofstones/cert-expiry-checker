# cert-expiry-checker

[![CI](https://github.com/cutterofstones/cert-expiry-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/cutterofstones/cert-expiry-checker/actions/workflows/ci.yml)

Tiny **Python 3** CLI that checks TLS certificate expiry for **hosts** and/or **PEM files**, and exits **1** if any cert is expired or within a day threshold.

Sanitised portfolio / lab demo — not a full PKI/monitoring product.

## When you’d use this

| Situation | What to run |
|-----------|-------------|
| Weekly hygiene: will anything die in the next 30 days? | `python src/check_certs.py samples/targets-pem.txt --days 30` |
| Gate a change / cron job on cert health | same — non-zero exit on fail |
| Live internet check of public sites | `python src/check_certs.py samples/targets-hosts.txt` |

Same ops habit: probe → decide → exit code automation can use.

## Requirements

- **Python 3.10+**
- **`certifi`** + **`cryptography`**

```powershell
python -m pip install -r requirements.txt
```

Mac / Linux: `python3 -m pip install -r requirements.txt`

`certifi` avoids common Windows `CERTIFICATE_VERIFY_FAILED` errors on live host checks (same pattern as `http-health-checker`).

## Targets file format

One target per line (`#` comments allowed):

```
example.com
example.com:443
pem:samples/ok.pem
```

## Test it

### One-time setup

```powershell
cd $HOME\cert-expiry-checker
python -m pip install -r requirements.txt
```

### Automated (offline — preferred)

```powershell
python -m unittest discover -s tests -v
```

Mac / Linux: `python3 -m unittest discover -s tests -v`

Expect: all tests `OK`.

### PEM demo (offline)

```powershell
python src\check_certs.py samples\targets-ok.txt --days 30
echo $LASTEXITCODE

python src\check_certs.py samples\targets-pem.txt --days 30
echo $LASTEXITCODE
```

**Expect:**

- `targets-ok.txt` → OK, exit **0**
- `targets-pem.txt` → FAIL on expiring-soon + expired, exit **1**

### Live hosts (needs network)

```powershell
python src\check_certs.py samples\targets-hosts.txt --days 30
echo $LASTEXITCODE
```

## What's inside

| Path | Purpose |
|------|---------|
| `src/check_certs.py` | CLI expiry checker |
| `requirements.txt` | `certifi` + `cryptography` |
| `samples/*.pem` | Lab certs: ok / expiring-soon / expired |
| `samples/targets-*.txt` | Target lists for demos |
| `tests/test_check_certs.py` | Offline unit tests |

## Author

Matthew Gray (`cutterofstones`) — built for learning and job applications.
