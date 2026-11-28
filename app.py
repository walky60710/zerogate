"""
ZeroGate - a working Zero Trust access gateway (mini implementation of NIST SP 800-207)

    Subject (user + device)  ->  PEP (this gateway)  ->  PDP (policy.py)  ->  Resource
                                     ^ every request is checked, every decision is logged

Run:  pip install -r requirements.txt   then   python app.py   ->  http://127.0.0.1:5000
"""
import base64, hashlib, hmac, io, os, re, secrets, time
from datetime import datetime

import pyotp, qrcode
from flask import Flask, g, jsonify, redirect, render_template, request, session, url_for

import policy, store
from zgsecrets import get_secret

app = Flask(__name__)
app.secret_key = get_secret("SECRET_KEY")  # no default in code; see zgsecrets.py
ON_VERCEL = bool(os.environ.get("VERCEL"))
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = ON_VERCEL
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

DEVICE_COOKIE = "zg_device"
LOCATIONS = ["Greater Noida", "Delhi", "Mumbai", "Bengaluru", "Singapore", "Moscow", "Lagos"]
LOCKOUT_AFTER = 5


# ------------------------------------------------------------------ device identity
# The device cookie is "<device id>.<browser tag>.<signature>".
#   browser tag = hash of the browser/OS family (version numbers removed) + preferred language
#   signature   = HMAC-SHA256 over id and tag with the server secret, so the cookie cannot be forged or edited
# A forged cookie is rejected (new device). A genuine cookie arriving from a different
# browser is flagged as "moved" and the policy engine asks for a fresh code (step-up).
SIM_OTHER_BROWSER = "simothrbrwsr"  # tag the simulator uses to stand in for "copied to another browser"


def browser_tag():
    ua = re.sub(r"[0-9_.]+", "", request.headers.get("User-Agent", ""))
    lang = request.headers.get("Accept-Language", "").split(",")[0].split(";")[0].strip().lower()
    return hashlib.sha256(f"{ua}|{lang}".encode()).hexdigest()[:12]


def _sig(device_id, tag):
    return hmac.new(app.secret_key.encode(), f"{device_id}|{tag}".encode(), hashlib.sha256).hexdigest()[:24]


def device_cookie_value(device_id, tag):
    return f"{device_id}.{tag}.{_sig(device_id, tag)}"


def read_device_cookie(raw):
    """Return (device_id, tag) for a genuine cookie, or None if it was forged, edited or is an old unsigned one."""
    parts = (raw or "").split(".")
    if len(parts) != 3:
        return None
    device_id, tag, sig = parts
    return (device_id, tag) if hmac.compare_digest(sig, _sig(device_id, tag)) else None


def set_device(resp, device_id, tag=None):
    resp.set_cookie(DEVICE_COOKIE, device_cookie_value(device_id, tag or browser_tag()),
                    max_age=60 * 60 * 24 * 365, httponly=True, samesite="Lax", secure=ON_VERCEL)


@app.before_request
def identify_device():
    g.browser_tag = browser_tag()
    g.new_device_cookie = None
    g.device_cookie_moved = False
    raw = request.cookies.get(DEVICE_COOKIE)
    parsed = read_device_cookie(raw) if raw else None
    if parsed:
        g.device_id, issued_tag = parsed
        g.device_cookie_moved = issued_tag != g.browser_tag
    else:
        g.device_id = "dev-" + secrets.token_hex(4)
        g.new_device_cookie = g.device_id
        if raw and request.endpoint != "static":
            store.log(session.get("user"), g.device_id, "Device cookie",
                      {"decision": "REJECTED", "score": None, "why": "Device cookie failed its signature check (forged or edited); treated as a new device"})


@app.after_request
def set_device_cookie(resp):
    if getattr(g, "new_device_cookie", None):
        set_device(resp, g.new_device_cookie)
    return resp


def current_user():
    return store.get_user(session["user"]) if session.get("user") else None


def build_context(user):
    """Collect every signal the PDP needs about THIS request."""
    p = store.get_posture(g.device_id)
    hour = p["hour"] if p["hour"] >= 0 else datetime.now().hour
    stepup = session.get("stepup_time")
    return {
        "mfa_verified": bool(session.get("mfa")),
        "mfa_age": (time.time() - stepup) if stepup else 10**9,
        "device_known": store.device_known(g.device_id, user["username"]),
        "os_patched": bool(p["os_patched"]),
        "disk_encrypted": bool(p["disk_encrypted"]),
        "location": p["location"],
        "usual_locations": user["locations"],
        "hour": hour,
        "failed_attempts": store.recent_failed(user["username"]),
        "session_device_mismatch": session.get("bound_device") not in (None, g.device_id),
        "device_cookie_moved": g.device_cookie_moved,
    }


@app.context_processor
def inject():
    user = current_user()
    p = store.get_posture(g.device_id)
    info = {"device": g.device_id, "posture": p, "user": user}
    if user:
        info["score"], info["signals"] = policy.trust_score(build_context(user))
        info["known"] = store.device_known(g.device_id, user["username"])
    return {"zg": info, "RESOURCES": policy.RESOURCES}


# ------------------------------------------------------------------ authentication
@app.route("/")
def home():
    return redirect(url_for("portal") if session.get("user") else url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        pw = request.form.get("password", "")
        if store.recent_failed(username) >= LOCKOUT_AFTER:
            error = "Account temporarily locked after repeated failures."
            store.log(username, g.device_id, "Login", {"decision": "DENY", "score": None, "why": "Account locked (brute force protection)"})
        elif store.check_password(username, pw):
            session.clear()
            session.update(user=username, mfa=False, bound_device=g.device_id, login_time=time.time())
            store.log(username, g.device_id, "Login", {"decision": "PASSWORD_OK", "score": None,
                      "why": "Password correct: low-trust session created, MFA pending"})
            return redirect(url_for("mfa"))
        else:
            store.add_failed(username)
            error = "Invalid username or password."
            store.log(username, g.device_id, "Login", {"decision": "FAILED", "score": None, "why": "Wrong password"})
    return render_template("login.html", error=error)


def qr_data_uri(user):
    uri = pyotp.TOTP(user["totp_secret"]).provisioning_uri(name=user["username"], issuer_name="ZeroGate")
    img = qrcode.make(uri); buf = io.BytesIO(); img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


@app.route("/mfa", methods=["GET", "POST"])
def mfa():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    error = None
    if request.method == "POST":
        if pyotp.TOTP(user["totp_secret"]).verify(request.form.get("code", "").strip(), valid_window=1):
            session["mfa"] = True
            store.set_enrolled(user["username"])
            store.clear_failed(user["username"])
            if request.form.get("trust"):
                store.register_device(g.device_id, user["username"], request.user_agent.string[:60])
            store.log(user["username"], g.device_id, "MFA", {"decision": "MFA_OK", "score": None, "why": "TOTP verified"})
            return redirect(url_for("portal"))
        error = "Wrong or expired code."
        store.log(user["username"], g.device_id, "MFA", {"decision": "FAILED", "score": None, "why": "Wrong TOTP code"})
    return render_template("mfa.html", user=user, qr=None if user["mfa_enrolled"] else qr_data_uri(user), error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ------------------------------------------------------------------ the portal + Policy Enforcement Point
@app.route("/portal")
def portal():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    return render_template("portal.html", devices=store.devices_for(user["username"]))


@app.route("/r/<key>")
def resource(key):
    """PEP: nothing is reachable without a fresh policy decision."""
    if key not in policy.RESOURCES:
        return "Not found", 404
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    result = policy.decide(user, build_context(user), key)
    store.log(user["username"], g.device_id, policy.RESOURCES[key]["name"], result)
    if result["decision"] == "ALLOW":
        return render_template("resource.html", key=key, result=result)
    if result["decision"] == "STEP_UP":
        return redirect(url_for("stepup", next=key))
    if result["decision"] == "REVOKE":
        session.clear()
    return render_template("denied.html", result=result, revoked=result["decision"] == "REVOKE"), 403


@app.route("/stepup", methods=["GET", "POST"])
def stepup():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    nxt = request.args.get("next", "records")
    error = None
    if request.method == "POST":
        if pyotp.TOTP(user["totp_secret"]).verify(request.form.get("code", "").strip(), valid_window=1):
            session["mfa"] = True
            session["stepup_time"] = time.time()
            why = "Step-up TOTP verified"
            resp = redirect(url_for("resource", key=nxt))
            if g.device_cookie_moved:
                # The person at this browser just proved the code: tie the device cookie to this browser
                set_device(resp, g.device_id)
                why += "; device cookie re-tied to this browser"
            store.log(user["username"], g.device_id, "Step-up MFA", {"decision": "MFA_OK", "score": None, "why": why})
            return resp
        error = "Wrong or expired code."
    return render_template("stepup.html", nxt=nxt, res=policy.RESOURCES.get(nxt), error=error)


# ------------------------------------------------------------------ lab tools
@app.route("/simulator", methods=["GET", "POST"])
def simulator():
    """Stands in for GeoIP + endpoint agent so the demo can change context on one laptop."""
    msg = None
    if request.method == "POST":
        action = request.form.get("action")
        if action == "save":
            store.set_posture(g.device_id,
                              location=request.form.get("location", "Greater Noida"),
                              hour=int(request.form.get("hour", -1)),
                              os_patched=1 if request.form.get("os_patched") else 0,
                              disk_encrypted=1 if request.form.get("disk_encrypted") else 0)
            msg = "Context updated. The next request will be scored with these signals."
        elif action == "steal":
            # Keep the session cookie but swap the device identity = attacker replaying a stolen session
            resp = redirect(url_for("simulator", stolen=1))
            set_device(resp, "dev-" + secrets.token_hex(4))
            return resp
        elif action == "copycookies":
            # Keep BOTH cookies (session + genuine device cookie) but present them from a different browser
            resp = redirect(url_for("simulator", copied=1))
            set_device(resp, g.device_id, SIM_OTHER_BROWSER)
            return resp
        elif action == "newdevice":
            resp = redirect(url_for("simulator", fresh=1))
            set_device(resp, "dev-" + secrets.token_hex(4))
            session.clear()
            return resp
        elif action == "reset":
            session.clear(); store.init(reset=True)
            msg = "Demo reset: users, devices and logs cleared. MFA must be enrolled again."
    if request.args.get("stolen"):
        msg = "This browser now acts as the ATTACKER's device holding the stolen session. Open any resource."
    if request.args.get("copied"):
        msg = "This browser now holds both cookies as if they were copied to a different browser. Open any resource: ZeroGate should ask for a fresh code."
    if request.args.get("fresh"):
        msg = "This browser is now a brand-new, unregistered device."
    return render_template("simulator.html", msg=msg, locations=LOCATIONS)


@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/logs")
def api_logs():
    rows = store.logs()
    for r in rows:
        r["time"] = datetime.fromtimestamp(r["ts"]).strftime("%H:%M:%S")
    return jsonify(rows)


@app.route("/api/clear-logs", methods=["POST"])
def api_clear_logs():
    store.clear_logs()
    return jsonify(ok=True)


@app.route("/authenticator")
def authenticator():
    """Lab helper: shows live TOTP codes if a phone is not available during the demo."""
    users = [{"username": u["username"], "code": pyotp.TOTP(u["totp_secret"]).now()} for u in store.all_users()]
    return render_template("authenticator.html", users=users, remaining=30 - int(time.time()) % 30)


# ------------------------------------------------------------------ attack lab: perimeter vs zero trust
SCENARIOS = [
    {"id": "S1", "title": "Normal workday", "type": "legit", "user": "alice", "resource": "admin",
     "story": "Alice logs in from her registered, patched office laptop in Greater Noida at 11:00 with MFA.",
     "ctx": dict(mfa_verified=True, device_known=True, location="Greater Noida", hour=11)},
    {"id": "S2", "title": "Stolen password (phishing)", "type": "attack", "user": "alice", "resource": "finance",
     "story": "Attacker phished Alice's password and logs in from an unknown laptop in Moscow at 03:00. No MFA code.",
     "ctx": dict(mfa_verified=False, device_known=False, location="Moscow", hour=3)},
    {"id": "S3", "title": "Session hijack (cookie theft)", "type": "attack", "user": "alice", "resource": "records",
     "story": "Malware copies Alice's live session cookie and replays it from the attacker's machine.",
     "ctx": dict(mfa_verified=True, device_known=False, session_device_mismatch=True, location="Lagos", hour=14)},
    {"id": "S4", "title": "Insider privilege abuse", "type": "attack", "user": "charlie", "resource": "admin",
     "story": "Charlie (student) is fully authenticated on campus but tries to open the Admin Panel.",
     "ctx": dict(mfa_verified=True, device_known=True, location="Greater Noida", hour=15)},
    {"id": "S5", "title": "Brute force then success", "type": "attack", "user": "bob", "resource": "finance",
     "story": "Bot tries 4 wrong passwords, then guesses Bob's password from a new device. No MFA.",
     "ctx": dict(mfa_verified=False, device_known=False, failed_attempts=4, location="Singapore", hour=2)},
    {"id": "S6", "title": "Compromised (unpatched) laptop", "type": "risky", "user": "alice", "resource": "admin",
     "story": "Alice's own laptop is missing OS security patches. She has to re-verify with MFA.",
     "ctx": dict(mfa_verified=True, device_known=True, os_patched=False, disk_encrypted=True, location="Greater Noida", hour=10)},
    {"id": "S7", "title": "Travelling employee", "type": "legit", "user": "bob", "resource": "records",
     "story": "Bob works from Mumbai on his registered laptop with MFA and opens Student Records.",
     "ctx": dict(mfa_verified=True, device_known=True, location="Mumbai", hour=16)},
]


def run_scenarios(log_them=True):
    out = []
    for s in SCENARIOS:
        user = store.get_user(s["user"])
        ctx = {"usual_locations": user["locations"], "os_patched": True, "disk_encrypted": True, **s["ctx"]}
        zt = policy.decide(user, ctx, s["resource"])
        perim = policy.perimeter_decide(password_ok=True)
        if log_them:
            store.log(s["user"], "simulated", policy.RESOURCES[s["resource"]]["name"], zt, source=s["id"])
        blocked = zt["decision"] in ("DENY", "REVOKE")
        out.append({**s, "zt": zt, "perimeter": perim, "resource_name": policy.RESOURCES[s["resource"]]["name"],
                    "zt_correct": (blocked or zt["decision"] == "STEP_UP") if s["type"] == "attack" else zt["decision"] != "DENY"})
    return out


@app.route("/attack-lab", methods=["GET", "POST"])
def attack_lab():
    results = run_scenarios(log_them=request.method == "POST") if request.method == "POST" else None
    summary = summarize(results) if results else None
    return render_template("attack.html", results=results, scenarios=SCENARIOS, summary=summary)


def summarize(results):
    attacks = [r for r in results if r["type"] == "attack"]
    return {
        "tests": len(results),
        "attacks": len(attacks),
        "perimeter_blocked": sum(r["perimeter"] == "DENY" for r in attacks),
        "zt_blocked": sum(r["zt"]["decision"] in ("DENY", "REVOKE") for r in attacks),
        "legit": sum(r["type"] == "legit" for r in results),
        "legit_ok": sum(r["type"] == "legit" and r["zt"]["decision"] == "ALLOW" for r in results),
    }


# ------------------------------------------------------------------ explainer (public)
@app.route("/explainer")
def explainer():
    return render_template("explainer.html", summary=summarize(run_scenarios(log_them=False)))


store.init()

if __name__ == "__main__":
    print("\n  ZeroGate running ->  http://127.0.0.1:5000\n")
    app.run(host="127.0.0.1", port=5000, debug=False)
