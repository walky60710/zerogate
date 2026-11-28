"""ZeroGate - where the two server secrets come from.

SECRET_KEY   signs the Flask session cookie and the device cookie.
ZG_TOTP_SEED derives each demo user's TOTP secret (the 6-digit codes).

Neither has a default in the code: a default would be public on GitHub, and anyone who
knows it could forge a signed-in session or compute the demo users' codes.

On Vercel both must be set as environment variables, or the app refuses to start.
On a laptop, random values are created once and kept in .zerogate-secrets.json (git-ignored).
"""
import json, os, secrets

MIN_LENGTH = 32
LOCAL_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".zerogate-secrets.json")
HOW_TO = ('In Vercel open the project, then Settings > Environment Variables, add {name} with a long random value '
          '(make one with: python3 -c "import secrets; print(secrets.token_urlsafe(48))"), then redeploy.')


def get_secret(name):
    value = os.environ.get(name, "").strip()
    if value:
        if os.environ.get("VERCEL") and len(value) < MIN_LENGTH:
            raise RuntimeError(f"{name} is only {len(value)} characters; use at least {MIN_LENGTH}. " + HOW_TO.format(name=name))
        return value
    if os.environ.get("VERCEL"):
        raise RuntimeError(f"{name} is not set, so ZeroGate will not start. " + HOW_TO.format(name=name))
    return _local_secret(name)


def _local_secret(name):
    stored = {}
    if os.path.exists(LOCAL_FILE):
        with open(LOCAL_FILE) as f:
            stored = json.load(f)
    if name not in stored:
        stored[name] = secrets.token_urlsafe(48)
        fd = os.open(LOCAL_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(stored, f, indent=2)
    return stored[name]


def get_access_code():
    """The shared code that opens the project demo. Set DEMO_ACCESS_CODE on Vercel (8+ characters).
    Locally a short code is created once, kept in .zerogate-secrets.json and printed at start-up."""
    value = os.environ.get("DEMO_ACCESS_CODE", "").strip()
    if value:
        if os.environ.get("VERCEL") and len(value) < 8:
            raise RuntimeError("DEMO_ACCESS_CODE is shorter than 8 characters. " + ("In Vercel open the project, then Settings > Environment Variables, add DEMO_ACCESS_CODE with at least 8 characters "
         "that people can type, such as iilm-zg-4821, then redeploy. Share it only with the people who should see the demo."))
        return value
    if os.environ.get("VERCEL"):
        raise RuntimeError("DEMO_ACCESS_CODE is not set, so nobody could open the demo. " + ("In Vercel open the project, then Settings > Environment Variables, add DEMO_ACCESS_CODE with at least 8 characters "
         "that people can type, such as iilm-zg-4821, then redeploy. Share it only with the people who should see the demo."))
    stored = {}
    if os.path.exists(LOCAL_FILE):
        with open(LOCAL_FILE) as f:
            stored = json.load(f)
    if "DEMO_ACCESS_CODE" not in stored:
        stored["DEMO_ACCESS_CODE"] = "zg-" + secrets.token_hex(3)
        fd = os.open(LOCAL_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(stored, f, indent=2)
    return stored["DEMO_ACCESS_CODE"]
