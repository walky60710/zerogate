"""ZeroGate - tiny SQLite store for users, registered devices, failed logins and the decision log."""
import base64, hashlib, hmac, json, os, sqlite3, time
import pyotp
from zgsecrets import get_secret
from werkzeug.security import generate_password_hash, check_password_hash

# On Vercel the project folder is read-only; /tmp is the only writable place (it resets on cold starts).
DB = "/tmp/zerogate.db" if os.environ.get("VERCEL") else os.path.join(os.path.dirname(os.path.abspath(__file__)), "zerogate.db")

# TOTP secrets are derived from a seed so every server instance agrees on them (no random per-instance secrets).
TOTP_SEED = get_secret("ZG_TOTP_SEED")  # no default in code; see zgsecrets.py


def totp_secret_for(username):
    digest = hmac.new(TOTP_SEED.encode(), username.encode(), hashlib.sha256).digest()[:20]
    return base64.b32encode(digest).decode()

# Demo identities (password, role, normal locations)
SEED_USERS = [
    ("alice", "Alice@123", "admin", ["Greater Noida", "Delhi"], "Alice Sharma - IT Administrator"),
    ("bob", "Bob@123", "finance", ["Greater Noida", "Delhi"], "Bob Verma - Finance Officer"),
    ("charlie", "Charlie@123", "student", ["Greater Noida"], "Charlie Singh - Student"),
]


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init(reset=False):
    if reset and os.path.exists(DB):
        os.remove(DB)
    con = db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, pw TEXT, role TEXT, locations TEXT,
        display TEXT, totp_secret TEXT, mfa_enrolled INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS devices(device_id TEXT, username TEXT, label TEXT, registered REAL,
        PRIMARY KEY(device_id, username));
    CREATE TABLE IF NOT EXISTS posture(device_id TEXT PRIMARY KEY, os_patched INTEGER DEFAULT 1,
        disk_encrypted INTEGER DEFAULT 1, location TEXT DEFAULT 'Greater Noida', hour INTEGER DEFAULT -1);
    CREATE TABLE IF NOT EXISTS failed(username TEXT, ts REAL);
    CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, username TEXT, device TEXT,
        resource TEXT, score INTEGER, decision TEXT, why TEXT, signals TEXT, source TEXT, actor TEXT);
    CREATE TABLE IF NOT EXISTS demo_attempts(ip TEXT, ts REAL);
    CREATE TABLE IF NOT EXISTS attack_runs(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, kind TEXT,
        params TEXT, score INTEGER, decision TEXT, perimeter TEXT, login_mfa TEXT);
    """)
    try:  # databases created before the actor column existed
        con.execute("ALTER TABLE log ADD COLUMN actor TEXT")
    except sqlite3.OperationalError:
        pass
    for u, pw, role, locs, disp in SEED_USERS:
        if not con.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
            con.execute("INSERT INTO users VALUES(?,?,?,?,?,?,0)",
                        (u, generate_password_hash(pw), role, json.dumps(locs), disp, totp_secret_for(u)))
    con.commit(); con.close()


def get_user(username):
    con = db(); r = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone(); con.close()
    if not r:
        return None
    u = dict(r); u["locations"] = json.loads(u["locations"]); return u


def all_users():
    con = db(); rows = [dict(r) for r in con.execute("SELECT * FROM users")]; con.close(); return rows


def check_password(username, pw):
    u = get_user(username)
    return bool(u and check_password_hash(u["pw"], pw))


def set_enrolled(username):
    con = db(); con.execute("UPDATE users SET mfa_enrolled=1 WHERE username=?", (username,)); con.commit(); con.close()


def device_known(device_id, username):
    con = db(); r = con.execute("SELECT 1 FROM devices WHERE device_id=? AND username=?", (device_id, username)).fetchone(); con.close()
    return bool(r)


def register_device(device_id, username, label):
    con = db(); con.execute("INSERT OR IGNORE INTO devices VALUES(?,?,?,?)", (device_id, username, label, time.time())); con.commit(); con.close()


def devices_for(username):
    con = db(); rows = [dict(r) for r in con.execute("SELECT * FROM devices WHERE username=?", (username,))]; con.close(); return rows


def get_posture(device_id):
    con = db()
    r = con.execute("SELECT * FROM posture WHERE device_id=?", (device_id,)).fetchone()
    if not r:
        con.execute("INSERT INTO posture(device_id) VALUES(?)", (device_id,)); con.commit()
        r = con.execute("SELECT * FROM posture WHERE device_id=?", (device_id,)).fetchone()
    con.close(); return dict(r)


def set_posture(device_id, **kw):
    get_posture(device_id)
    con = db()
    for k, v in kw.items():
        con.execute(f"UPDATE posture SET {k}=? WHERE device_id=?", (v, device_id))
    con.commit(); con.close()


def add_failed(username):
    con = db(); con.execute("INSERT INTO failed VALUES(?,?)", (username, time.time())); con.commit(); con.close()


def recent_failed(username, window=900):
    con = db(); n = con.execute("SELECT COUNT(*) FROM failed WHERE username=? AND ts>?", (username, time.time() - window)).fetchone()[0]; con.close()
    return n


def clear_failed(username):
    con = db(); con.execute("DELETE FROM failed WHERE username=?", (username,)); con.commit(); con.close()


def log(username, device, resource, result, source="live", actor=None):
    con = db()
    con.execute("INSERT INTO log(ts,username,device,resource,score,decision,why,signals,source,actor) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (time.time(), username, device, resource, result.get("score"), result["decision"], result.get("why", ""),
                 json.dumps(result.get("signals", [])), source, actor))
    con.commit(); con.close()


def logs(limit=200):
    con = db(); rows = [dict(r) for r in con.execute("SELECT * FROM log ORDER BY id DESC LIMIT ?", (limit,))]; con.close()
    for r in rows:
        r["signals"] = json.loads(r["signals"] or "[]")
    return rows


def clear_logs():
    con = db(); con.execute("DELETE FROM log"); con.commit(); con.close()


# ---------- demo access: failed access-code attempts per network address
def add_demo_attempt(ip):
    con = db(); con.execute("INSERT INTO demo_attempts VALUES(?,?)", (ip, time.time())); con.commit(); con.close()


def recent_demo_attempts(ip, window=900):
    con = db(); n = con.execute("SELECT COUNT(*) FROM demo_attempts WHERE ip=? AND ts>?", (ip, time.time() - window)).fetchone()[0]; con.close()
    return n


def clear_demo_attempts(ip):
    con = db(); con.execute("DELETE FROM demo_attempts WHERE ip=?", (ip,)); con.commit(); con.close()


# ---------- live attack lab: every run, for the feed and replays
def add_attack_run(actor, kind, params, score, decision, perimeter, login_mfa):
    con = db()
    cur = con.execute("INSERT INTO attack_runs(ts,actor,kind,params,score,decision,perimeter,login_mfa) VALUES(?,?,?,?,?,?,?,?)",
                      (time.time(), actor, kind, json.dumps(params), score, decision, perimeter, login_mfa))
    con.commit(); rid = cur.lastrowid; con.close(); return rid


def attack_runs(limit=20, after=0):
    con = db()
    rows = [dict(r) for r in con.execute("SELECT * FROM attack_runs WHERE id>? ORDER BY id DESC LIMIT ?", (after, limit))]
    con.close()
    for r in rows:
        r["params"] = json.loads(r["params"])
    return rows


def get_attack_run(rid):
    con = db(); r = con.execute("SELECT * FROM attack_runs WHERE id=?", (rid,)).fetchone(); con.close()
    if not r:
        return None
    r = dict(r); r["params"] = json.loads(r["params"]); return r
