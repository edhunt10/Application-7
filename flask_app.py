import hashlib, hmac, json, logging, os, re, secrets, sys, threading, time, uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from cryptography.fernet import Fernet
from flask import Flask, abort, g, has_request_context, jsonify, render_template, request, session
from werkzeug.middleware.proxy_fix import ProxyFix


LOG_FILE = os.environ.get("LOG_FILE", "/app/logs/audit.log")

class UTCJsonFormatter(logging.Formatter):
    """Writes each log record as one JSON line with a UTC timestamp ending in Z."""
    def format(self, record):
        event = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc)
                          .isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname,
            "component": "flask-vault",
            "event": record.getMessage(),
        }
        event.update(getattr(record, "fields", {}))
        return json.dumps(event)

AUDIT = logging.getLogger("audit")
AUDIT.setLevel(logging.INFO)                 # INFO, not DEBUG
AUDIT.propagate = False
for handler in (logging.StreamHandler(sys.stdout), logging.FileHandler(LOG_FILE)):
    handler.setFormatter(UTCJsonFormatter())
    AUDIT.addHandler(handler)


SECRETS_DIR = Path("/run/secrets")
DEFAULT_TTL = 24 * 3600          # secret lifetime unless told otherwise: 24 hours


def read_docker_secret(name):
    """Read one Docker secret file. Stop the app if it's missing (fail closed)."""
    try:
        return (SECRETS_DIR / name).read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        sys.exit(f"FATAL: secret '{name}' not found")


app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)   # trust exactly one proxy: Nginx


app.config.update(
    SECRET_KEY=read_docker_secret("flask_session_key"),   # signs the login cookie
    SESSION_COOKIE_SECURE=True,        # cookie only sent over HTTPS
    SESSION_COOKIE_HTTPONLY=True,      # JavaScript can't read it
    SESSION_COOKIE_SAMESITE="Strict",  # other sites can't send it
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=15),     # auto-logout after 15 minutes
    MAX_CONTENT_LENGTH=16 * 1024,      # requests bigger than 16 KB get 413
)


class EncryptedStore:
    """Holds secrets as Fernet ciphertext, each with an owner and an expiry time."""

    def __init__(self, key):
        self._fernet = Fernet(key)
        self._data = {}
        self._lock = threading.Lock()          # gunicorn threads share this store

    def put(self, name, value, ttl, owner):
        with self._lock:
            self._data[name] = {
                "ct": self._fernet.encrypt(value.encode()),   # only ciphertext is kept
                "owner": owner,
                "expires": time.time() + ttl,
            }

    def get(self, name):
        with self._lock:
            item = self._data.get(name)
            if item is None:
                return None
            if item["expires"] <= time.time():   # expired: remove and treat as missing
                del self._data[name]
                return None
            return self._fernet.decrypt(item["ct"]).decode()

    def search(self, query):
        now = time.time()
        with self._lock:
            for n in [n for n, i in self._data.items() if i["expires"] <= now]:
                del self._data[n]
            return [{"name": n,
                     "owner": i["owner"],
                     "expires_utc": datetime.fromtimestamp(i["expires"], timezone.utc).isoformat()}
                    for n, i in sorted(self._data.items()) if query in n]    # names only, never values

    def delete(self, name):
        with self._lock:
            if name in self._data:
                del self._data[name]
                return True
            return False


STORE = EncryptedStore(read_docker_secret("vault_master_key").encode())
for name, value in json.loads(read_docker_secret("vault_seed.json")).items():
    STORE.put(name, value, DEFAULT_TTL, owner="seed")



USERS = json.loads(read_docker_secret("vault_tokens.json"))       # {user: {sha256, role}}
TOKEN_RE = re.compile(r"^v7_([a-z][a-z0-9]{2,31})_([A-Za-z0-9_-]{43})$")
ROLE_RANK = {"reader": 1, "writer": 2, "admin": 3}
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")   # 1-64 chars: lowercase, digits, _ . -
QUERY_RE = re.compile(r"^[a-z0-9_.-]{1,64}$")           # search text uses the same characters
MAX_VALUE_LEN = 4096
MIN_TTL, MAX_TTL = 60, 30 * 24 * 3600                    # 1 minute to 30 days


def audit(event, level=logging.INFO, **fields):
    """Write one audit line. Never pass secret values or tokens in here."""
    base = {}
    if has_request_context():
        base = {"request_id": g.get("request_id"), "src_ip": request.remote_addr,
                "user": g.get("user", "anonymous")}
    AUDIT.log(level, event, extra={"fields": {**base, **fields}})


audit("application_start", secrets_loaded=len(STORE.search("")))


def validate_token(raw):
    """Return (user, role) if the token is valid, otherwise None."""
    m = TOKEN_RE.fullmatch(raw or "")
    if not m:
        return None
    user = m.group(1)                                   # the username part of the token
    record = USERS.get(user)
    supplied = hashlib.sha256(raw.encode()).hexdigest()
    expected = record["sha256"] if record else "0" * 64 # same work even for unknown users
    if record is None or not hmac.compare_digest(supplied, expected):
        return None
    return user, record["role"]


def require_role(min_role):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            auth = request.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                identity = validate_token(auth[7:])            # API / curl
            elif "user" in session:
                identity = (session["user"], session["role"])  # browser, logged in
            else:
                identity = None
            if identity is None:
                audit("access_denied", logging.WARNING, reason="unauthenticated", route=request.path)
                abort(401)                                     # not logged in / bad token
            g.user, g.role = identity                          # remembered for this request
            if ROLE_RANK[g.role] < ROLE_RANK[min_role]:
                audit("access_denied", logging.WARNING, reason="insufficient_role", role=g.role, required=min_role, route=request.path)
                abort(403)                                     # logged in, but not allowed
            return view(*args, **kwargs)
        return wrapper
    return decorator


def csrf_token():
    """Return this session's CSRF token, creating one if needed."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]

app.jinja_env.globals["csrf_token"] = csrf_token    # lets index.html use {{ csrf_token() }}


@app.before_request
def start_request():
    g.request_id = uuid.uuid4().hex
    g.user = session.get("user", "anonymous")


@app.after_request
def log_request(response):
    audit("http_request", method=request.method,
          route=request.url_rule.rule if request.url_rule else request.path,
          status=response.status_code,
          outcome="success" if response.status_code < 400 else "failure")
    return response


@app.before_request
def check_csrf():
    """Runs before every request. Rejects browser POST/DELETE without a valid CSRF token."""
    if request.method not in ("POST", "DELETE"):
        return                                           # GETs change nothing
    if request.headers.get("Authorization", "").startswith("Bearer "):
        return                                           # API clients can't be forged
    expected = session.get("csrf")
    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    if not expected or not sent or not hmac.compare_digest(sent, expected):
        audit("csrf_rejected", logging.WARNING, route=request.path)
        abort(403)


@app.errorhandler(400)
@app.errorhandler(401)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
@app.errorhandler(429)
def http_error(e):
    return jsonify(error=e.name), e.code             # e.g. {"error": "Not Found"}, 404


@app.errorhandler(Exception)
def unexpected_error(e):
    audit("unhandled_error", logging.ERROR, error_type=type(e).__name__)
    return jsonify(error="Internal Server Error"), 500          # nothing useful to an attacker
    
    
@app.route('/')
def index():
    return render_template('index.html', user=session.get("user"), role=session.get("role"))

@app.post("/login")
def login():
    identity = validate_token(request.form.get("token", ""))
    if identity is None:
        audit("login_failure", logging.WARNING)
        abort(401)
    session.clear()                        # throw away any old session (stops session fixation)
    session["user"], session["role"] = identity
    session.permanent = True               # needed or the 15-minute timeout is ignored
    session["csrf"] = secrets.token_urlsafe(32)   # new token for the new session
    g.user = identity[0]
    audit("login_success", role=identity[1])
    return jsonify(user=identity[0], role=identity[1])


@app.post("/logout")
def logout():
    audit("logout")
    session.clear()
    return jsonify(status="logged out")

@app.post("/api/secrets/lookup")
@require_role("reader")
def lookup_secret():
    name = request.form.get("name", "")
    if not NAME_RE.fullmatch(name):
        abort(400)                       # invalid name
    value = STORE.get(name)
    if value is None:
        audit("secret_read", logging.WARNING, secret_name=name, result="not_found")
        abort(404)                       # missing or expired: same answer either way
    audit("secret_read", secret_name=name, result="success")
    return jsonify(name=name, value=value)


@app.post("/api/secrets")
@require_role("writer")
def store_secret():
    name = request.form.get("name","")
    value = request.form.get("value","")
    try:
        ttl = int(request.form.get("ttl_seconds", DEFAULT_TTL))
    except ValueError:
        abort(400)
    if not NAME_RE.fullmatch(name):
        abort(400)
    if not value or len(value) > MAX_VALUE_LEN:
        abort(400)
    if ttl < MIN_TTL or ttl > MAX_TTL:
        abort(400)
    STORE.put(name, value, ttl, owner=g.user)
    audit("secret_stored", secret_name=name, ttl_seconds=ttl)
    return jsonify(status="stored", name=name, ttl_seconds=ttl), 201


@app.get("/api/secrets")
@require_role("reader")
def search_secrets():
    q = request.args.get("q", "")
    if q and not QUERY_RE.fullmatch(q):
        abort(400)
    results = STORE.search(q)
    audit("secret_search", query=q, matches=len(results))
    return jsonify(results=results)
    

@app.delete("/api/secrets/<name>")
@require_role("admin")
def delete_secret(name):
    if not NAME_RE.fullmatch(name):
        abort(400)
    if not STORE.delete(name):
        abort(404)
    audit("secret_deleted", secret_name=name)     
    return "", 204                           #(204 = done, nothing to send back)


@app.get("/healthz")
def healthz():
    return "ok"

if __name__ == "__main__":
    app.run(host="0.0.0.0")



