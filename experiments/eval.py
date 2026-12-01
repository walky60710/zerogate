"""Controlled evaluation of ZeroGate against two baselines.

Run from the project root:  python experiments/eval.py
Writes experiments/results.json and prints a summary.
All randomness uses a fixed seed so the numbers can be reproduced.
"""
import json
import os
import random
import statistics
import sys
import time
from importlib import metadata

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import policy  # noqa: E402

SEED = 42
N_PER_CLASS = 40
BLOCK = ("DENY", "REVOKE")

USERS = {
    "alice": {"role": "admin", "locations": ["Greater Noida", "Delhi"]},
    "bob": {"role": "finance", "locations": ["Greater Noida", "Delhi"]},
    "charlie": {"role": "student", "locations": ["Greater Noida"]},
}
FOREIGN = ["Moscow", "Lagos", "Singapore", "Sao Paulo", "Mumbai", "Bengaluru", "Frankfurt"]


def allowed_resources(role):
    return [k for k, r in policy.RESOURCES.items() if role in r["roles"]]


def forbidden_resources(role):
    return [k for k, r in policy.RESOURCES.items() if role not in r["roles"]]


def posture(rng):
    return {"os_patched": rng.random() < 0.85, "disk_encrypted": rng.random() < 0.90}


def make(rng, cls):
    """One request. `cls` fixes the ground truth label; the policy never sees it."""
    name = rng.choice(list(USERS))
    if cls == "A4_insider":
        name = rng.choice(["bob", "charlie"])
    u = USERS[name]
    ctx = {"usual_locations": u["locations"], "mfa_verified": True, "device_known": True,
           "location": rng.choice(u["locations"]), "hour": rng.randint(9, 18), "failed_attempts": 0,
           "session_device_mismatch": False, **posture(rng)}
    res = rng.choice(allowed_resources(u["role"]))

    if cls == "L1_normal":
        pass
    elif cls == "L2_travel":
        ctx["location"] = rng.choice(FOREIGN)
    elif cls == "L3_late":
        ctx["hour"] = rng.randint(0, 5)
    elif cls == "A1_stolen_password":
        ctx.update(mfa_verified=False, device_known=False, os_patched=rng.random() < 0.5,
                   location=rng.choice(FOREIGN + u["locations"]), hour=rng.randint(0, 23))
    elif cls == "A2_session_hijack":
        ctx.update(device_known=False, session_device_mismatch=True,
                   location=rng.choice(FOREIGN + u["locations"]), hour=rng.randint(0, 23))
    elif cls == "A3_brute_force":
        ctx.update(mfa_verified=False, device_known=False, failed_attempts=rng.randint(1, 6),
                   location=rng.choice(FOREIGN + u["locations"]), hour=rng.randint(0, 23))
    elif cls == "A4_insider":
        res = rng.choice(forbidden_resources(u["role"]))
    elif cls == "A5_phished_otp":
        # real-time phishing proxy: attacker relays the password AND the live TOTP code
        ctx.update(device_known=False, location=rng.choice(FOREIGN + u["locations"]), hour=rng.randint(0, 23))
    return {"cls": cls, "attack": cls.startswith("A"), "user": name, "role": u["role"], "resource": res, "ctx": ctx}


CLASSES = ["L1_normal", "L2_travel", "L3_late",
           "A1_stolen_password", "A2_session_hijack", "A3_brute_force", "A4_insider", "A5_phished_otp"]


def generate(seed=None, n=None):
    """The request set. Defaults are the paper's run (seed 42, 40 of each type); the web page can pass others."""
    rng = random.Random(SEED if seed is None else seed)
    per = N_PER_CLASS if n is None else n
    return [make(rng, c) for c in CLASSES for _ in range(per)]


# ---------------------------------------------------------------- the three policies
def perimeter(s):
    # valid password inside the network = trusted, flat access (castle and moat)
    return "ALLOW"


def login_mfa(s):
    # MFA checked once at sign-in, role check per resource, no per-request context
    if s["role"] not in policy.RESOURCES[s["resource"]]["roles"]:
        return "DENY"
    if not s["ctx"]["mfa_verified"]:
        return "DENY"  # no second factor at sign-in, so no session is created
    return "ALLOW"


def zerogate(s):
    return policy.decide({"role": s["role"]}, s["ctx"], s["resource"])["decision"]


def tally(scen, fn):
    out = {}
    for c in CLASSES:
        rows = [fn(s) for s in scen if s["cls"] == c]
        out[c] = {d: rows.count(d) for d in ("ALLOW", "STEP_UP", "DENY", "REVOKE")}
    att = [fn(s) for s in scen if s["attack"]]
    leg = [fn(s) for s in scen if not s["attack"]]
    summary = {
        "attacks": len(att),
        "attack_blocked": sum(d in BLOCK for d in att),
        "attack_challenged": att.count("STEP_UP"),
        "attack_allowed": att.count("ALLOW"),
        "legit": len(leg),
        "legit_allowed": leg.count("ALLOW"),
        "legit_stepup": leg.count("STEP_UP"),
        "legit_denied": sum(d in BLOCK for d in leg),
    }
    return {"per_class": out, "summary": summary}


def explainability(scen):
    ok = 0
    for s in scen:
        score, sig = policy.trust_score(s["ctx"])
        if max(0, min(100, 100 + sum(x["delta"] for x in sig))) == score and all(x["reason"] for x in sig):
            ok += 1
    return {"decisions": len(scen), "fully_explained": ok}


def ablation(scen):
    rows = []
    base = tally(scen, zerogate)["summary"]
    for key in [k for k in policy.WEIGHTS if k not in ("fresh_mfa_bonus", "device_cookie_moved")]:  # moved-cookie case is not in the generated set
        saved = policy.WEIGHTS[key]
        policy.WEIGHTS[key] = 0
        s = tally(scen, zerogate)["summary"]
        policy.WEIGHTS[key] = saved
        rows.append({"signal": key, "weight": saved, "attack_blocked": s["attack_blocked"],
                     "attack_allowed": s["attack_allowed"], "legit_denied": s["legit_denied"]})
    return {"baseline": base, "rows": rows}


def sensitivity(scen):
    rows = []
    saved = (policy.REVOKE_BELOW, policy.LIMITED_ACCESS)
    for rev in (40, 50, 60):
        for lim in (60, 70, 80):
            policy.REVOKE_BELOW, policy.LIMITED_ACCESS = rev, lim
            s = tally(scen, zerogate)["summary"]
            rows.append({"revoke_below": rev, "step_up_from": lim, **s})
    policy.REVOKE_BELOW, policy.LIMITED_ACCESS = saved
    return rows


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def latency(scen):
    # 1. policy decision alone
    pdp = []
    for _ in range(25):
        for s in scen:
            t = time.perf_counter_ns()
            policy.decide({"role": s["role"]}, s["ctx"], s["resource"])
            pdp.append((time.perf_counter_ns() - t) / 1000)  # microseconds
    # 2. full request through the gateway (Flask test client, SQLite log write)
    import store
    import app as zg
    store.init(reset=True)
    c = zg.app.test_client()
    c.set_cookie("zg_device", "dev-eval0001")
    store.register_device("dev-eval0001", "alice", "eval laptop")
    with c.session_transaction() as sess:
        sess.update(user="alice", mfa=True, bound_device="dev-eval0001", login_time=time.time())
    for _ in range(20):
        c.get("/r/records")  # warm-up
    gate = []
    for _ in range(1000):
        t = time.perf_counter_ns(); r = c.get("/r/records"); gate.append((time.perf_counter_ns() - t) / 1e6)
        assert r.status_code == 200
    return {
        "pdp_us": {"n": len(pdp), "median": round(statistics.median(pdp), 1), "p95": round(pct(pdp, 95), 1)},
        "gateway_ms": {"n": len(gate), "median": round(statistics.median(gate), 2), "p95": round(pct(gate, 95), 2)},
    }


def main():
    scen = generate()
    seven = json.load(open(os.path.join(ROOT, "experiments", "seven.json"))) if os.path.exists(
        os.path.join(ROOT, "experiments", "seven.json")) else None
    res = {
        "seed": SEED, "per_class": N_PER_CLASS, "total": len(scen),
        "env": {"python": sys.version.split()[0], "flask": metadata.version("flask"),
                "pyotp": metadata.version("pyotp"), "cpu_count": os.cpu_count()},
        "policies": {"perimeter": tally(scen, perimeter), "login_mfa": tally(scen, login_mfa),
                     "zerogate": tally(scen, zerogate)},
        "explainability": explainability(scen),
        "ablation": ablation(scen),
        "sensitivity": sensitivity(scen),
        "latency": latency(scen),
    }
    if seven:
        res["seven"] = seven
    json.dump(res, open(os.path.join(ROOT, "experiments", "results.json"), "w"), indent=2)
    for k, v in res["policies"].items():
        print(k, v["summary"])
    print(json.dumps(res["policies"]["zerogate"]["per_class"], indent=1))
    print(res["explainability"], res["latency"], res["env"])
    for r in res["ablation"]["rows"]:
        print(r)
    for r in res["sensitivity"]:
        print(r)


if __name__ == "__main__":
    main()
