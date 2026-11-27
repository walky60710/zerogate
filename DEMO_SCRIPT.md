# ZeroGate live demo script (about 6 minutes)

## Before class (10 min)
1. `python app.py`, open http://127.0.0.1:5000 in Chrome.
2. Context Simulator → **Reset everything**.
3. Log in as **alice**, scan the QR with your phone's authenticator, verify, leave "Register this device" ticked. Log out.
4. Keep three tabs ready: Portal, **Security Dashboard**, Attack Lab. Keep an **incognito window** open but empty.
5. Backup: if the phone is not working, the Lab Authenticator tab shows the codes.

## 1. The real user (1 min)
- Log in as alice + MFA. Portal shows **trust score 100**.
- Open **Admin Panel** → ALLOW. "Every click goes through the gateway; refresh and it's checked again."
- Switch to the Dashboard tab: the decision is already logged with its reason.

## 2. Stolen password (1.5 min), the main moment
- In the **incognito window**: Context Simulator → Location **Moscow**, Hour **03:00** → Apply.
- Log in as alice with the **correct password**. On the MFA screen click **Skip**. "The attacker doesn't have her phone."
- Open **Finance Ledger** → **Session revoked, score 15**. Read the four reasons out loud.
- Line to say: "A VPN would have let this person straight in. The password was correct."

## 3. Session hijack (1 min)
- Back in the normal window (alice logged in): Context Simulator → **Replay session from attacker device**.
- Open Student Records → **REVOKE, score 0**: "Session token used from a different device".

## 4. Insider (45 s)
- Log in as **charlie** (student) with MFA. Open Admin Panel → **DENY** even at score 100: least privilege.

## 5. Unpatched laptop → step-up (45 s)
- Log in as alice again. Context Simulator → untick **OS fully patched** → Apply.
- Open Admin Panel → **step-up MFA** page. Enter the code → allowed. "We don't just block, we ask for more proof."

## 6. The numbers (1 min)
- Attack Lab → **Run all scenarios**: perimeter stops **0/4** attacks, ZeroGate **4/4**, legit users **2/2**.
- End on the Dashboard showing every decision.

## Likely viva questions
- **Why a score instead of yes/no?** Risk is gradual; a score lets us ask for more proof (step-up) instead of always blocking.
- **Where do the weights come from?** Hand-tuned from the risk of each signal; future work is learning them from logs.
- **What's simulated?** Location and device posture (no GeoIP/agent in a lab). Passwords (hashed), TOTP, device binding and revocation are real.
- **Which standard?** NIST SP 800-207: app.py is the Policy Enforcement Point, policy.py the Policy Decision Point.
- **How is the session hijack detected?** The session is bound to the device ID at login; a mismatch costs 60 points.
