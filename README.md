# ZeroGate: a working Zero Trust access gateway

Major project: *Zero Trust Architecture for Cloud Computing*, IILM University (Session 2026-27).
Team: Aditya Raj, Bhavesh Jangir, Manish Kumar, Mohammad Fahim. Guide: Dr. Ashok Kumar.

ZeroGate puts a demo cloud portal (Student Records, Finance Ledger, Admin Panel) behind a gateway that
scores **every request** on identity, device and context, then allows, asks for step-up MFA, denies,
or revokes the session. It follows the NIST SP 800-207 model: Policy Enforcement Point (`app.py`) and
Policy Decision Point (`policy.py`).

New to zero trust? Open `/explainer` first: a public page that explains the five parts and the results, no sign-in needed.

## Run it (Windows, Mac or Linux)

You need Python 3.9 or newer.

```bash
cd zerogate
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000** in Chrome. To start completely fresh, delete `zerogate.db` or use
*Context Simulator → Reset everything*.

## Deploy on Vercel

The repo is ready for Vercel's zero-config Flask support (`app.py` at the root exports `app`).

1. Go to vercel.com/new and import this GitHub repo. Leave every build setting on its default.
2. Under **Environment Variables**, add `SECRET_KEY` and `ZG_TOTP_SEED`, each a random string of at
   least 32 characters. Make one with `python3 -c "import secrets; print(secrets.token_urlsafe(48))"`.
   Also add `DEMO_ACCESS_CODE`, at least 8 characters: the code students and examiners type on the
   **Project demo** page. Only the explainer is public; everything else sits behind that code.
   The app refuses to start on Vercel if either is missing or too short: there are no defaults in the
   code, because a default in a public repo would let anyone forge a session or compute the MFA codes.
   Changing `ZG_TOTP_SEED` later means everyone re-scans the MFA QR code.
3. Click **Deploy**.

On Vercel the database lives in `/tmp`, so registered devices and the decision log reset when the
server goes cold. Users, passwords and MFA secrets are rebuilt identically each time, so logins keep working.
The attack feed and the security log also live there, so if Vercel runs two copies of the server at once,
two visitors can briefly see different feeds.

## What is behind the demo code

- **Playground**: where to start, the three demo accounts and a reset button.
- **Attack lab**: launch one of six attacks (stolen password, session hijack, brute force, insider,
  phished code, copied cookies), watch each check ZeroGate makes, and compare with perimeter security and
  login-only MFA. Every run lands in a shared feed and the security log, with the name of whoever ran it.
- **Evaluation**: all 320 requests from the paper (seed 42), filterable, with each request's signals and a
  CSV download. It reruns the same code as `experiments/eval.py`, so the numbers match the paper.
- **Security log**, **context simulator** and **lab authenticator**, as before.

Running locally needs no set-up: the first run creates random values in `.zerogate-secrets.json`
(git-ignored) and reuses them after that.

## Demo accounts

| User | Password | Role | Can open |
|---|---|---|---|
| alice | Alice@123 | admin | Records, Finance, Admin |
| bob | Bob@123 | finance | Records, Finance |
| charlie | Charlie@123 | student | Records |

MFA: scan the QR code with Google Authenticator / Microsoft Authenticator / iPhone Passwords on first login.
No phone? Open **Lab Authenticator** in the top menu for the current codes.

## Trust score

Start at 100 and subtract per risk signal:

| Signal | Points |
|---|---|
| MFA not completed | -30 |
| Unknown device | -25 |
| Session cookie used from another device | -60 |
| Unusual location | -20 |
| OS missing patches | -15 |
| Disk not encrypted | -10 |
| Request between 00:00 and 06:00 | -10 |
| Each recent failed login (max 4) | -5 |
| Fresh step-up MFA (last 5 min) | +10 |

Decision: role must be allowed (least privilege) → score < 50 revokes the session → score ≥ the
resource's minimum (Records 70, Finance 85, Admin 90) allows → 70-89 asks for step-up MFA → otherwise deny.

## Files

| File | What it does |
|---|---|
| `app.py` | Gateway (PEP), login, MFA, step-up, simulator, dashboard, attack lab, explainer |
| `policy.py` | Policy engine (PDP): trust score and decision rules |
| `store.py` | SQLite storage for users, devices, failed logins, decision log |
| `templates/` | Web pages |

## What is simulated

Location and device posture come from the *Context Simulator* page so the demo runs on one laptop.
In production they would come from GeoIP and an endpoint agent (e.g. Intune). Everything else
(password hashing, TOTP MFA, device binding, session revocation, logging) is real.
