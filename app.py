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
from zgsecrets import get_secret, get_access_code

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
            zlog(session.get("user"), g.device_id, "Device cookie",
                      {"decision": "REJECTED", "score": None, "why": "Device cookie failed its signature check (forged or edited); treated as a new device"})


@app.after_request
def set_device_cookie(resp):
    if getattr(g, "new_device_cookie", None):
        set_device(resp, g.new_device_cookie)
    return resp


def zlog(username, device, resource, result, source="live"):
    store.log(username, device, resource, result, source=source, actor=session.get("demo_name"))


DEMO_KEYS = ("demo_name", "demo_seen")


def clear_user_session():
    """Sign the demo USER out (alice/bob/charlie) but keep the visitor's demo access."""
    keep = {k: session[k] for k in DEMO_KEYS if k in session}
    session.clear(); session.update(keep)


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
    return {"zg": info, "RESOURCES": policy.RESOURCES, "demo_name": session.get("demo_name")}


# ------------------------------------------------------------------ authentication
# ------------------------------------------------------------------ demo access (the only door besides the explainer)
DEMO_CODE = get_access_code()
DEMO_IDLE_SECONDS = 2 * 60 * 60
DEMO_MAX_TRIES = 5
PUBLIC_ENDPOINTS = {"home", "explainer", "demo", "static"}


def client_ip():
    return (request.headers.get("X-Real-Ip") or request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            or request.remote_addr or "unknown")


def safe_next(target):
    return target if target and target.startswith("/") and not target.startswith("//") else url_for("playground")


@app.before_request
def demo_gate():
    if request.endpoint in PUBLIC_ENDPOINTS or request.endpoint is None:
        return None
    seen = session.get("demo_seen", 0)
    if session.get("demo_name") and time.time() - seen < DEMO_IDLE_SECONDS:
        session["demo_seen"] = time.time()
        return None
    if session.get("demo_name"):  # idle too long: end the whole demo session
        session.clear()
    if request.path.startswith("/api/"):
        return jsonify(error="Demo access needed"), 401
    nxt = request.full_path.rstrip("?") if request.query_string else request.path
    return redirect(url_for("demo", next=nxt))


@app.route("/")
def home():
    return redirect(url_for("explainer"))


@app.route("/demo", methods=["GET", "POST"])
def demo():
    nxt = safe_next(request.values.get("next"))
    if session.get("demo_name") and request.method == "GET":
        return redirect(nxt)
    error, name, ip = None, "", client_ip()
    if request.method == "POST":
        name = " ".join(request.form.get("name", "").split())[:40]
        tries = store.recent_demo_attempts(ip)
        if tries >= DEMO_MAX_TRIES:
            error = "Too many wrong codes from this network. Try again in 15 minutes."
        elif not name:
            error = "Enter your name. It is shown next to your actions in the security log."
        elif hmac.compare_digest(request.form.get("code", "").strip(), DEMO_CODE):
            store.clear_demo_attempts(ip)
            session.clear()
            session.update(demo_name=name, demo_seen=time.time())
            zlog(None, g.device_id, "Demo access", {"decision": "DEMO_OK", "score": None, "why": f"{name} opened the project demo"})
            return redirect(nxt)
        else:
            store.add_demo_attempt(ip)
            left = DEMO_MAX_TRIES - tries - 1
            error = (f"That code did not work. {left} {'try' if left == 1 else 'tries'} left before a 15-minute pause."
                     if left > 0 else "That code did not work. Wait 15 minutes before trying again.")
    return render_template("demo.html", error=error, name=name, nxt=nxt), (400 if error else 200)


@app.route("/demo/leave", methods=["POST"])
def demo_leave():
    session.clear()
    return redirect(url_for("explainer"))


@app.route("/playground")
def playground():
    accounts = [{"username": u, "password": pw, "role": role,
                 "can_open": [r["name"] for k, r in policy.RESOURCES.items() if role in r["roles"]]}
                for u, pw, role, _locs, _d in store.SEED_USERS]
    return render_template("playground.html", accounts=accounts, reset=request.args.get("reset"))


@app.route("/playground/reset", methods=["POST"])
def playground_reset():
    clear_user_session()
    store.init(reset=True)
    zlog(None, g.device_id, "Demo reset", {"decision": "INFO", "score": None, "why": "Devices, failed sign-ins, logs and attack runs cleared"})
    return redirect(url_for("playground", reset=1))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        pw = request.form.get("password", "")
        if store.recent_failed(username) >= LOCKOUT_AFTER:
            error = "Account temporarily locked after repeated failures."
            zlog(username, g.device_id, "Login", {"decision": "DENY", "score": None, "why": "Account locked (brute force protection)"})
        elif store.check_password(username, pw):
            clear_user_session()
            session.update(user=username, mfa=False, bound_device=g.device_id, login_time=time.time())
            zlog(username, g.device_id, "Login", {"decision": "PASSWORD_OK", "score": None,
                      "why": "Password correct: low-trust session created, MFA pending"})
            return redirect(url_for("mfa"))
        else:
            store.add_failed(username)
            error = "Invalid username or password."
            zlog(username, g.device_id, "Login", {"decision": "FAILED", "score": None, "why": "Wrong password"})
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
            zlog(user["username"], g.device_id, "MFA", {"decision": "MFA_OK", "score": None, "why": "TOTP verified"})
            return redirect(url_for("portal"))
        error = "Wrong or expired code."
        zlog(user["username"], g.device_id, "MFA", {"decision": "FAILED", "score": None, "why": "Wrong TOTP code"})
    return render_template("mfa.html", user=user, qr=None if user["mfa_enrolled"] else qr_data_uri(user), error=error)


@app.route("/logout")
def logout():
    clear_user_session()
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
    zlog(user["username"], g.device_id, policy.RESOURCES[key]["name"], result)
    if result["decision"] == "ALLOW":
        return render_template("resource.html", key=key, result=result)
    if result["decision"] == "STEP_UP":
        return redirect(url_for("stepup", next=key))
    if result["decision"] == "REVOKE":
        clear_user_session()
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
            zlog(user["username"], g.device_id, "Step-up MFA", {"decision": "MFA_OK", "score": None, "why": why})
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
            clear_user_session()
            return resp
        elif action == "reset":
            clear_user_session(); store.init(reset=True)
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
            zlog(s["user"], "simulated", policy.RESOURCES[s["resource"]]["name"], zt, source=s["id"])
        blocked = zt["decision"] in ("DENY", "REVOKE")
        out.append({**s, "zt": zt, "perimeter": perim, "resource_name": policy.RESOURCES[s["resource"]]["name"],
                    "zt_correct": (blocked or zt["decision"] == "STEP_UP") if s["type"] == "attack" else zt["decision"] != "DENY"})
    return out


# ------------------------------------------------------------------ live attack lab
ATTACKS = {
    "stolen_password": {"label": "Stolen password", "about": "Right password, no code, new laptop",
                        "defaults": dict(victim="alice", page="finance", location="Moscow", hour=3, code="no", attempts=0),
                        "device_known": False},
    "session_hijack": {"label": "Session hijack", "about": "Signed-in cookie replayed from another machine",
                       "defaults": dict(victim="bob", page="finance", location="Lagos", hour=14, code="yes", attempts=0),
                       "device_known": False, "session_device_mismatch": True},
    "brute_force": {"label": "Brute force", "about": "Wrong guesses, then the right password",
                    "defaults": dict(victim="bob", page="finance", location="Singapore", hour=2, code="no", attempts=4),
                    "device_known": False},
    "insider": {"label": "Insider", "about": "A real user opens a page outside their role",
                "defaults": dict(victim="charlie", page="admin", location="Greater Noida", hour=15, code="yes", attempts=0),
                "device_known": True},
    "phished_code": {"label": "Phished code", "about": "Password and live code relayed by a phishing kit",
                     "defaults": dict(victim="alice", page="records", location="Greater Noida", hour=11, code="yes", attempts=0),
                     "device_known": False},
    "copied_cookies": {"label": "Copied cookies", "about": "Both cookies moved to another browser",
                       "defaults": dict(victim="bob", page="records", location="Greater Noida", hour=10, code="yes", attempts=0),
                       "device_known": True, "device_cookie_moved": True},
}
VICTIMS = ["alice", "bob", "charlie"]


def attack_params(src, kind=None):
    """Read and clamp the console's inputs; anything missing comes from the attack's defaults."""
    kind = kind or src.get("kind", "stolen_password")
    if kind not in ATTACKS:
        kind = "stolen_password"
    d = ATTACKS[kind]["defaults"]
    pick = lambda k, allowed: src.get(k) if src.get(k) in allowed else d[k]
    try:
        hour = min(23, max(0, int(src.get("hour", d["hour"]))))
    except (TypeError, ValueError):
        hour = d["hour"]
    try:
        attempts = min(4, max(0, int(src.get("attempts", d["attempts"]))))
    except (TypeError, ValueError):
        attempts = d["attempts"]
    return {"kind": kind, "victim": pick("victim", VICTIMS), "page": pick("page", list(policy.RESOURCES)),
            "location": pick("location", LOCATIONS), "hour": hour, "code": pick("code", ["yes", "no"]),
            "attempts": attempts if kind == "brute_force" else 0}


def run_attack(p):
    """Build the request an attacker would send and put it through the real policy engine and both baselines."""
    a, user = ATTACKS[p["kind"]], store.get_user(p["victim"])
    ctx = {"mfa_verified": p["code"] == "yes", "device_known": a["device_known"], "os_patched": True, "disk_encrypted": True,
           "location": p["location"], "usual_locations": user["locations"], "hour": p["hour"],
           "failed_attempts": p["attempts"], "session_device_mismatch": a.get("session_device_mismatch", False),
           "device_cookie_moved": a.get("device_cookie_moved", False)}
    z = policy.decide(user, ctx, p["page"])
    lm = zg_eval.login_mfa({"role": user["role"], "resource": p["page"], "ctx": ctx})
    return ctx, z, "ALLOW", lm


def attack_trace(p, ctx, z):
    """One row per check the gateway makes, in order, with the points each one cost (from the policy's own signals)."""
    user, res = store.get_user(p["victim"]), policy.RESOURCES[p["page"]]
    pts = {}
    for sig in z["signals"]:
        pts.setdefault(sig["signal"], {"delta": 0, "reason": sig["reason"]})["delta"] += sig["delta"]
    k, v = p["kind"], p["victim"]
    arrive = {"session_hijack": f"Carrying {v}'s signed-in session cookie, from another machine",
              "insider": f"From {v}'s own registered laptop", "copied_cookies": f"With both of {v}'s cookies, in a different browser"
              }.get(k, "From a laptop ZeroGate has never seen")
    password = {"stolen_password": "Correct (phished)", "phished_code": "Correct (phished)",
                "brute_force": f"Correct, after {p['attempts']} wrong guesses" if p["attempts"] else "Correct (guessed)",
                "session_hijack": "Not asked: the stolen session is already signed in",
                "copied_cookies": "Not asked: the copied session is already signed in", "insider": "Correct (their own)"}[k]
    if ctx["mfa_verified"]:
        code = {"phished_code": "Entered (relayed live by the phishing kit)", "session_hijack": "Entered earlier by the real user",
                "copied_cookies": "Entered earlier by the real user", "insider": "Entered"}.get(k, "Entered (relayed live)")
    else:
        code = "Never entered"
    usual = " or ".join(user["locations"])
    steps = [
        ("Request arrives at the gateway", f"GET /r/{p['page']} as {v}. {arrive}", None),
        ("Identity check: password", password, None),
        ("Identity check: 6-digit code", code, pts.get("no_mfa")),
        ("Device check", pts["unknown_device"]["reason"] if "unknown_device" in pts else f"Registered to {v}", pts.get("unknown_device")),
    ]
    if "device_cookie_moved" in pts:
        steps.append(("Device cookie check", pts["device_cookie_moved"]["reason"], pts["device_cookie_moved"]))
    if "session_device_mismatch" in pts:
        steps.append(("Session check", pts["session_device_mismatch"]["reason"], pts["session_device_mismatch"]))
    steps += [
        ("Context: location", f"{p['location']}; usual is {usual}", pts.get("unusual_location")),
        ("Context: time", f"{p['hour']:02d}:00, " + ("between 00:00 and 06:00" if "off_hours" in pts else "normal hours"), pts.get("off_hours")),
    ]
    if "failed_attempt" in pts:
        steps.append(("Recent failed sign-ins", f"{p['attempts']} wrong passwords in the last 15 minutes", pts["failed_attempt"]))
    steps.append(("Device health", "Patched, disk encrypted", None))
    allowed_role = user["role"] in res["roles"]
    art = "An" if user['role'][:1].lower() in "aeiou" else "A"
    steps.append(("Role check", f"{art} {user['role']} may open {res['name']}" if allowed_role else f"{art} {user['role']} may not open {res['name']}",
                  {"delta": 0, "block": not allowed_role}))
    return [{"t": f"0.{i:02d}s", "title": t, "detail": d, "delta": (x or {}).get("delta"), "block": (x or {}).get("block", False)}
            for i, (t, d, x) in enumerate(steps)]


def attack_variations(p):
    """Three one-click changes that run a similar attack, each with the score it would get."""
    user = store.get_user(p["victim"])
    out = []
    if p["code"] == "no":
        out.append(("Give the attacker the code", {**p, "kind": "phished_code" if p["kind"] in ("stolen_password", "brute_force") else p["kind"], "code": "yes", "attempts": 0}))
    elif p["kind"] in ("phished_code", "stolen_password"):
        out.append(("Take the code away", {**p, "kind": "stolen_password", "code": "no"}))
    else:
        out.append(("Try it as a phished code instead", {**attack_params({}, "phished_code"), "victim": p["victim"], "page": p["page"]}))
    local = user["locations"][0]
    if (p["location"], p["hour"]) != (local, 11):
        out.append((f"Attack from {local} at 11:00", {**p, "location": local, "hour": 11}))
    else:
        out.append(("Attack from Moscow at 03:00", {**p, "location": "Moscow", "hour": 3}))
    if p["page"] != "records":
        out.append(("Aim at Student records", {**p, "page": "records"}))
    else:
        out.append(("Aim at Admin panel", {**p, "page": "admin"}))
    res = []
    for label, q in out:
        _, z, _, _ = run_attack(q)
        res.append({"label": label, "params": q, "score": z["score"], "decision": z["decision"],
                    "what": f"{ATTACKS[q['kind']]['label']}, {q['victim']} \u2192 {policy.RESOURCES[q['page']]['name']}, {q['location']} {q['hour']:02d}:00"})
    return res


def feed_rows(after=0):
    rows = store.attack_runs(limit=20, after=after)
    for r in rows:
        r["time"] = datetime.fromtimestamp(r["ts"]).strftime("%H:%M:%S")
        r["label"] = ATTACKS.get(r["kind"], {}).get("label", r["kind"])
        r["page_name"] = policy.RESOURCES[r["params"]["page"]]["name"]
    return rows


def launch(p):
    ctx, z, perim, lm = run_attack(p)
    rid = store.add_attack_run(session.get("demo_name"), p["kind"], p, z["score"], z["decision"], perim, lm)
    zlog(p["victim"], "attack lab", policy.RESOURCES[p["page"]]["name"], {**z, "why": f"Attack lab, {ATTACKS[p['kind']]['label'].lower()}: {z['why']}"},
         source="attack-lab")
    session["fresh_run"] = rid
    return rid


@app.route("/attack-lab", methods=["GET", "POST"])
def attack_lab():
    if request.method == "POST":
        action = request.form.get("action", "launch")
        if action == "scripted":
            results = run_scenarios(log_them=True)
            return render_template("attack.html", tab="scripted", results=results, scenarios=SCENARIOS, summary=summarize(results),
                                   attacks=ATTACKS, feed=feed_rows())
        if action == "replay":
            old = store.get_attack_run(request.form.get("run", type=int) or 0)
            if not old:
                return redirect(url_for("attack_lab"))
            p = attack_params(old["params"], old["kind"])
        else:
            p = attack_params(request.form)
        return redirect(url_for("attack_lab", run=launch(p)) + "#trace")
    if request.args.get("tab") == "scripted":
        return render_template("attack.html", tab="scripted", results=None, scenarios=SCENARIOS, summary=None, attacks=ATTACKS, feed=feed_rows())
    run = store.get_attack_run(request.args.get("run", type=int) or 0)
    if run:
        p = attack_params(run["params"], run["kind"])
    else:
        p = attack_params(request.args, request.args.get("kind"))
    trace = variations = z = None
    if run:
        ctx, z, perim, lm = run_attack(p)
        trace, variations = attack_trace(p, ctx, z), attack_variations(p)
        run.update(perimeter=perim, login_mfa=lm)
    fresh = run is not None and session.pop("fresh_run", None) == run["id"]
    return render_template("attack.html", tab="live", p=p, run=run, z=z, trace=trace, variations=variations, fresh=fresh,
                           attacks=ATTACKS, victims=VICTIMS, locations=LOCATIONS, feed=feed_rows(), res=policy.RESOURCES,
                           defaults={k: v["defaults"] for k, v in ATTACKS.items()})


@app.route("/attack-lab/feed")
def attack_feed():
    return render_template("_feed_rows.html", feed=feed_rows(after=request.args.get("after", 0, type=int)))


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


# ------------------------------------------------------------------ evaluation: the paper's 320 requests, inspectable
import csv, importlib.util
_spec = importlib.util.spec_from_file_location("zg_eval", os.path.join(os.path.dirname(os.path.abspath(__file__)), "experiments", "eval.py"))
zg_eval = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(zg_eval)

CLASS_INFO = {
    "L1_normal": ("Normal work", "legit"), "L2_travel": ("Travelling", "legit"), "L3_late": ("Working late", "legit"),
    "A1_stolen_password": ("Stolen password", "attack"), "A2_session_hijack": ("Session hijack", "attack"),
    "A3_brute_force": ("Brute force", "attack"), "A4_insider": ("Insider, wrong role", "attack"),
    "A5_phished_otp": ("Phished code, relayed live", "attack"),
}
DECISIONS = ["ALLOW", "STEP_UP", "DENY", "REVOKE"]
ATTACK_TYPES = sum(1 for _, k in CLASS_INFO.values() if k == "attack")   # 5
MAX_PER_TYPE = 1000          # up to 5,000 attacks + 3,000 real-user requests in one run
EVAL_CACHE = {}              # (seed, per_type) -> (rows, run_at); a few recent runs only


def eval_run_args(src):
    """Seed and requests-per-type from the URL. Nothing given = the paper's run (seed 42, 40 of each)."""
    try:
        seed = int(src.get("seed", zg_eval.SEED))
    except (TypeError, ValueError):
        seed = zg_eval.SEED
    try:
        per = int(src.get("n", zg_eval.N_PER_CLASS))
    except (TypeError, ValueError):
        per = zg_eval.N_PER_CLASS
    return max(0, min(seed, 10**9)), max(1, min(per, MAX_PER_TYPE))


def run_link(seed, per):
    """URL arguments that pick a run; empty for the paper's run so old links stay the same."""
    return {} if (seed, per) == (zg_eval.SEED, zg_eval.N_PER_CLASS) else {"seed": seed, "n": per}


def evaluation_rows(seed=None, per=None, force=False):
    """Generate the request set for this seed and size, and decide every request with all three policies."""
    seed = zg_eval.SEED if seed is None else seed
    per = zg_eval.N_PER_CLASS if per is None else per
    key = (seed, per)
    if key not in EVAL_CACHE or force:
        rows = []
        for i, s in enumerate(zg_eval.generate(seed, per), 1):
            z = policy.decide({"role": s["role"]}, s["ctx"], s["resource"])
            label, kind = CLASS_INFO[s["cls"]]
            rows.append({"id": i, "cls": s["cls"], "label": label, "kind": kind, "user": s["user"], "role": s["role"],
                         "resource": s["resource"], "resource_name": policy.RESOURCES[s["resource"]]["name"],
                         "min": policy.RESOURCES[s["resource"]]["min_score"], "ctx": s["ctx"],
                         "score": z["score"], "decision": z["decision"], "why": z["why"], "signals": z["signals"],
                         "perimeter": zg_eval.perimeter(s), "login_mfa": zg_eval.login_mfa(s)})
        EVAL_CACHE.pop(key, None)
        EVAL_CACHE[key] = (rows, datetime.now())
        while len(EVAL_CACHE) > 4:
            EVAL_CACHE.pop(next(iter(EVAL_CACHE)))
    return EVAL_CACHE[key]


def evaluation_summary(rows):
    att = [r for r in rows if r["kind"] == "attack"]; leg = [r for r in rows if r["kind"] == "legit"]
    allowed = lambda rs, k: sum(r[k] == "ALLOW" for r in rs)
    by_type = []
    for cls, (label, kind) in CLASS_INFO.items():
        rs = [r for r in rows if r["cls"] == cls]
        by_type.append({"cls": cls, "label": label, "kind": kind, "n": len(rs),
                        "perimeter": allowed(rs, "perimeter"), "login_mfa": allowed(rs, "login_mfa"),
                        "zg": {d: sum(r["decision"] == d for r in rs) for d in DECISIONS}})
    pct = lambda a, b: f"{100 * a / b:.1f}%" if b else "0%"
    return {"total": len(rows), "attacks": len(att), "legit": len(leg),
            "perimeter_allowed": allowed(att, "perimeter"), "login_mfa_allowed": allowed(att, "login_mfa"),
            "zg_allowed": allowed(att, "decision"), "legit_allowed": allowed(leg, "decision"),
            "legit_stepup": sum(r["decision"] == "STEP_UP" for r in leg),
            "legit_denied": sum(r["decision"] in ("DENY", "REVOKE") for r in leg), "by_type": by_type,
            "pct": {"perimeter": pct(allowed(att, "perimeter"), len(att)), "login_mfa": pct(allowed(att, "login_mfa"), len(att)),
                    "zg": pct(allowed(att, "decision"), len(att))}}


def evaluation_filter(rows, args):
    cls, dec, q = args.get("type", ""), args.get("decision", ""), args.get("q", "").strip().lstrip("#")
    out = [r for r in rows if (not cls or r["cls"] == cls) and (not dec or r["decision"] == dec)
           and (not q or str(r["id"]) == q)]
    return out, {"type": cls, "decision": dec, "q": q}


@app.route("/evaluation", methods=["GET", "POST"])
def evaluation():
    if request.args.get("attacks") is not None or request.args.get("random"):
        # "Run" form: total attacks -> requests per type; a random seed is picked once and put in the URL,
        # so the run can be repeated and shared
        try:
            total = int(request.args.get("attacks", ATTACK_TYPES * zg_eval.N_PER_CLASS))
        except ValueError:
            total = ATTACK_TYPES * zg_eval.N_PER_CLASS
        per = max(1, min(MAX_PER_TYPE, round(total / ATTACK_TYPES)))
        if request.args.get("random"):
            seed = secrets.randbelow(100000)
        else:
            seed, _ = eval_run_args(request.args)
        rows, _ = evaluation_rows(seed, per, force=True)
        s = evaluation_summary(rows)
        zlog(None, g.device_id, "Evaluation", {"decision": "INFO", "score": None,
             "why": f"Evaluation run: seed {seed}, {s['attacks']} attacks + {s['legit']} real-user requests; "
                    f"ZeroGate let in {s['zg_allowed']}, login-only MFA {s['login_mfa_allowed']}, perimeter {s['perimeter_allowed']}"})
        return redirect(url_for("evaluation", ran=1, **run_link(seed, per)))
    seed, per = eval_run_args(request.args)
    link = run_link(seed, per)
    if request.method == "POST":  # "Run again" with the same seed and size
        evaluation_rows(seed, per, force=True)
        zlog(None, g.device_id, "Evaluation", {"decision": "INFO", "score": None,
             "why": f"Evaluation rerun with seed {seed} ({per * len(CLASS_INFO)} requests)"})
        return redirect(url_for("evaluation", rerun=1, **{k: v for k, v in request.args.items() if k not in ("rerun", "ran")}))
    rows, run_at = evaluation_rows(seed, per)
    shown, f = evaluation_filter(rows, request.args)
    per_page = 20
    pages = max(1, -(-len(shown) // per_page))
    page = min(max(1, request.args.get("page", 1, type=int)), pages)
    sel_id = request.args.get("id", type=int)
    if f["q"] and shown and not sel_id:
        sel_id = shown[0]["id"]
    selected = next((r for r in rows if r["id"] == sel_id), None)
    return render_template("evaluation.html", s=evaluation_summary(rows), rows=shown[(page - 1) * per_page: page * per_page],
                           shown=len(shown), page=page, pages=pages, f=f, selected=selected, classes=CLASS_INFO,
                           decisions=DECISIONS, run_at=run_at, seed=seed, per=per, link=link,
                           paper=not link, max_attacks=ATTACK_TYPES * MAX_PER_TYPE,
                           rerun=request.args.get("rerun"), ran=request.args.get("ran"))


@app.route("/evaluation/request/<int:rid>")
def evaluation_request(rid):
    seed, per = eval_run_args(request.args)
    r = next((x for x in evaluation_rows(seed, per)[0] if x["id"] == rid), None)
    if not r:
        return "Not found", 404
    return render_template("_eval_detail.html", r=r)


@app.route("/evaluation.csv")
def evaluation_csv():
    seed, per = eval_run_args(request.args)
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["id", "type", "kind", "user", "role", "page", "page_needs", "mfa_verified", "device_registered", "os_patched",
                "disk_encrypted", "location", "usual_locations", "hour", "failed_attempts", "session_on_other_device",
                "score", "signals", "zerogate", "perimeter", "login_only_mfa", "reason"])
    for r in evaluation_rows(seed, per)[0]:
        c = r["ctx"]
        w.writerow([r["id"], r["label"], r["kind"], r["user"], r["role"], r["resource_name"], r["min"], c["mfa_verified"],
                    c["device_known"], c["os_patched"], c["disk_encrypted"], c["location"], "; ".join(c["usual_locations"]),
                    c["hour"], c["failed_attempts"], c["session_device_mismatch"], r["score"],
                    "; ".join(f"{x['signal']} {x['delta']:+d}" for x in r["signals"]), r["decision"], r["perimeter"], r["login_mfa"], r["why"]])
    return app.response_class(buf.getvalue(), mimetype="text/csv",
                              headers={"Content-Disposition": f"attachment; filename=zerogate-evaluation-seed{seed}-{per * len(CLASS_INFO)}.csv"})


# ------------------------------------------------------------------ explainer (public)
@app.route("/explainer")
def explainer():
    return render_template("explainer.html", summary=summarize(run_scenarios(log_them=False)))


store.init()

if __name__ == "__main__":
    print("\n  ZeroGate running ->  http://127.0.0.1:5000\n")
    app.run(host="127.0.0.1", port=5000, debug=False)
