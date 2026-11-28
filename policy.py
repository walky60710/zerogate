"""
ZeroGate - Policy Decision Point (PDP)

This is the "brain" of the Zero Trust model (NIST SP 800-207: Policy Engine).
For EVERY request it computes a trust score (0-100) from identity, device and
context signals, then decides ALLOW / STEP_UP / DENY / REVOKE.

Thresholds follow our design doc:
    90-100  -> full access
    70-89   -> limited access, step-up MFA for sensitive resources
    < 70    -> access denied
    < 50    -> session revoked (assume breach)
"""

# ---- Protected resources: who may use them (least privilege) and how much trust they need
RESOURCES = {
    "records": {"name": "Student Records", "roles": ["admin", "finance", "student"], "min_score": 70, "level": "Low"},
    "finance": {"name": "Finance Ledger", "roles": ["admin", "finance"], "min_score": 85, "level": "Medium"},
    "admin":   {"name": "Admin Panel", "roles": ["admin"], "min_score": 90, "level": "High"},
}

# ---- How much each risk signal costs (tunable policy)
WEIGHTS = {
    "no_mfa": -30,            # identity not proven with second factor
    "unknown_device": -25,    # device never registered by this user
    "os_outdated": -15,       # device posture: missing security patches
    "no_disk_encryption": -10,
    "unusual_location": -20,  # outside the user's normal locations
    "off_hours": -10,         # 00:00 - 05:59
    "failed_attempt": -5,     # per recent failed login (max -20)
    "session_device_mismatch": -60,  # session cookie replayed from another device
    "device_cookie_moved": -15,      # genuine device cookie presented by a different browser
    "fresh_mfa_bonus": +10,   # MFA re-verified in the last 5 minutes
}

FULL_ACCESS = 90
LIMITED_ACCESS = 70
REVOKE_BELOW = 50
FRESH_MFA_SECONDS = 300


def trust_score(ctx):
    """Return (score, list of signals). ctx is a dict of facts about the request."""
    signals = []

    def add(key, reason):
        signals.append({"signal": key, "delta": WEIGHTS[key], "reason": reason})

    if not ctx.get("mfa_verified"):
        add("no_mfa", "Second factor (TOTP) not completed")
    if not ctx.get("device_known"):
        add("unknown_device", "Device is not registered for this user")
    if not ctx.get("os_patched", True):
        add("os_outdated", "Device OS is missing security updates")
    if not ctx.get("disk_encrypted", True):
        add("no_disk_encryption", "Device disk is not encrypted")
    if ctx.get("location") and ctx.get("location") not in ctx.get("usual_locations", []):
        add("unusual_location", f"Request from {ctx['location']} (usual: {', '.join(ctx.get('usual_locations', []))})")
    hour = ctx.get("hour", 12)
    if 0 <= hour < 6:
        add("off_hours", f"Request at {hour:02d}:00, outside normal hours")
    fails = min(ctx.get("failed_attempts", 0), 4)
    for _ in range(fails):
        add("failed_attempt", "Recent failed login attempt")
    if ctx.get("session_device_mismatch"):
        add("session_device_mismatch", "Session token used from a different device (possible hijack)")
    if ctx.get("device_cookie_moved"):
        add("device_cookie_moved", "Device cookie is genuine but was issued to a different browser (possibly copied)")
    if ctx.get("mfa_verified") and ctx.get("mfa_age", 10**9) <= FRESH_MFA_SECONDS:
        add("fresh_mfa_bonus", "MFA re-verified in the last 5 minutes")

    score = 100 + sum(s["delta"] for s in signals)
    return max(0, min(100, score)), signals


def decide(user, ctx, resource_key):
    """Policy decision for one request. Returns a dict the gateway (PEP) enforces."""
    res = RESOURCES[resource_key]
    score, signals = trust_score(ctx)
    base = {"score": score, "signals": signals, "resource": res["name"], "min_score": res["min_score"]}

    # 1. Least privilege: role must be allowed, no matter how trusted the session is
    if user["role"] not in res["roles"]:
        return {**base, "decision": "DENY", "why": f"Role '{user['role']}' is not permitted to access {res['name']} (least privilege)"}
    # 2. Assume breach: very low trust kills the whole session
    if score < REVOKE_BELOW:
        return {**base, "decision": "REVOKE", "why": f"Trust score {score} < {REVOKE_BELOW}: session revoked (assume breach)"}
    fresh = ctx.get("mfa_verified") and ctx.get("mfa_age", 10**9) <= FRESH_MFA_SECONDS
    # 3. A copied device cookie never gets straight in: whoever holds it must prove the code again
    if ctx.get("device_cookie_moved") and not fresh and score >= LIMITED_ACCESS:
        return {**base, "decision": "STEP_UP", "why": "Device cookie was issued to a different browser: re-verify with MFA"}
    # 4. Enough trust for this resource
    if score >= res["min_score"]:
        band = "full" if score >= FULL_ACCESS else "limited"
        return {**base, "decision": "ALLOW", "why": f"Trust score {score} >= {res['min_score']} required ({band} access band)"}
    # 5. Medium trust: ask the user to prove identity again
    if score >= LIMITED_ACCESS and not fresh:
        return {**base, "decision": "STEP_UP", "why": f"Trust score {score} is below {res['min_score']}: re-verify with MFA"}
    return {**base, "decision": "DENY", "why": f"Trust score {score} too low for {res['name']} (needs {res['min_score']})"}


def perimeter_decide(password_ok, on_network=True):
    """The legacy 'castle-and-moat' model we compare against: valid password inside the network = trusted."""
    if password_ok and on_network:
        return "ALLOW"
    return "DENY"
