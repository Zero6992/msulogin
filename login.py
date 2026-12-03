from flask import Flask, render_template, request, jsonify, make_response
import functools
import ipaddress
import logging
import os
import secrets
import threading
import time
import requests
import re
from urllib.parse import urlparse

from eth_account import Account
from eth_account.messages import encode_defunct
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman
from limits import parse_many
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
# Cap request bodies; the Procfile sets the same cap on waitress.
MAX_BODY_BYTES = int(os.environ.get("MAX_BODY_BYTES", "16384"))
app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
# Under the Procfile, waitress already applies the trusted X-Forwarded-For and
# X-Forwarded-Proto headers. ProxyFix would parse X-Forwarded-For a second time
# and could pick a different client address, so it is off by default. Turn it
# on (TRUST_PROXY_FIX=1) only when running without waitress's proxy options
# behind exactly one trusted proxy.
PROXY_FIX_ENABLED = os.environ.get("TRUST_PROXY_FIX", "0") == "1"
if PROXY_FIX_ENABLED:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

# Sessions keyed by server-issued opaque ID (delivered via HttpOnly cookie),
# never by the client-supplied wallet address.
user_sessions = {}
session_lock = threading.Lock()
SESSION_TTL_SECONDS = 5 * 60
# Absolute lifetime, so a session cannot be kept alive forever by refreshing.
SESSION_MAX_LIFETIME_SECONDS = int(os.environ.get("SESSION_MAX_LIFETIME_SECONDS", "600"))
SESSION_COOKIE_NAME = "msu_session"
# Disable only for plain-HTTP local dev: COOKIE_SECURE=0
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") != "0"
# Hard ceiling so a step-1 flood cannot grow user_sessions without bound.
MAX_SESSIONS = int(os.environ.get("MAX_SESSIONS", "1000"))
# Live sessions one client (IPv4 address or IPv6 /64) may hold at once.
MAX_SESSIONS_PER_CLIENT = int(os.environ.get("MAX_SESSIONS_PER_CLIENT", "3"))
RATE_LIMIT = os.environ.get("RATE_LIMIT", "30/minute")
# Step-1 requests that reach msu.io, per (wallet address, client): one client
# cannot churn one wallet's nonce.
STEP1_PER_ADDRESS_LIMIT = os.environ.get("STEP1_PER_ADDRESS_LIMIT", "5/minute")
# Looser cap per wallet address across all clients.
STEP1_PER_ADDRESS_GLOBAL_LIMIT = os.environ.get("STEP1_PER_ADDRESS_GLOBAL_LIMIT", "30/minute")
# Most JWT candidates kept per session (each one costs a verify round-trip).
MAX_JWT_CANDIDATES = 3
# Extra origins beyond same-host. Comma-separated. Empty = same-host only.
ALLOWED_ORIGINS = {o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()}

# Header in which the reverse proxy passes the real client IP (Railway:
# X-Real-IP). Empty = use the connection's remote address. Set it only when the
# proxy always sets this header itself, so clients cannot choose the value.
CLIENT_IP_HEADER = os.environ.get("CLIENT_IP_HEADER", "").strip()
# Key for requests whose client IP header is missing or malformed. One shared
# bucket, so a bad header cannot be used to rotate rate-limit keys.
UNKNOWN_CLIENT = "unknown-client"


def client_ip():
    """The caller's IP, used for rate limits and session quotas."""
    if not CLIENT_IP_HEADER:
        return get_remote_address()
    # If the proxy appended to a client-sent value, the proxy's entry is last.
    value = request.headers.get(CLIENT_IP_HEADER, "").split(",")[-1].strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return UNKNOWN_CLIENT


# In-memory storage is fine for Railway's typical single-instance deploy.
# Set RATELIMIT_STORAGE_URI=redis://... when scaling beyond one container.
limiter = Limiter(
    key_func=client_ip,
    app=app,
    default_limits=["200/minute"],
    storage_uri=os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
)

# Template currently has inline <script> and <style>, so 'unsafe-inline' is
# required for now. Google Fonts is loaded from a CDN.
_csp = {
    "default-src": "'self'",
    "script-src": ["'self'", "'unsafe-inline'"],
    "style-src": ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
    "font-src": ["'self'", "https://fonts.gstatic.com"],
    "img-src": ["'self'", "data:"],
    "connect-src": "'self'",
    "frame-ancestors": "'none'",
    "base-uri": "'self'",
    "form-action": "'self'",
}
# force_https is OFF by default because Railway terminates TLS at its edge
# and forwards plain HTTP to the container. Enable FORCE_HTTPS=1 once the
# proxy headers are trusted (waitress via the Procfile, or TRUST_PROXY_FIX=1) so
# request.is_secure reflects the real client connection.
Talisman(
    app,
    content_security_policy=_csp,
    force_https=os.environ.get("FORCE_HTTPS", "0") == "1",
    strict_transport_security=True,
    strict_transport_security_max_age=31536000,
    frame_options="DENY",
    referrer_policy="no-referrer",
    session_cookie_secure=COOKIE_SECURE,
)
JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])"
)
ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
SIGNATURE_RE = re.compile(r"^0x[0-9a-fA-F]{130}$")
# Base64/base64url alphabet. The gt value lands inside single-quoted JSON
# inside a msul:// URL; rejecting anything else prevents an upstream-supplied
# token from breaking out of the quoting or injecting launcher flags.
GT_RE = re.compile(r"^[A-Za-z0-9_.+\-/=]+$")
# Google Authenticator / MFA one-time code. Nexon's TOTP is 6 digits; accept
# up to 8 to be safe. The real correctness check is done server-side by MSU.
MFA_CODE_RE = re.compile(r"^[0-9]{6,8}$")
# Token characters accepted from the browser (JWT / base64url). Used with fullmatch.
MANUAL_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-.]{1,4096}")


def verify_signature(address, message, signature):
    """Recover signer from an EIP-191 personal_sign signature and compare."""
    if not (isinstance(address, str) and isinstance(message, str) and isinstance(signature, str)):
        return False
    try:
        recovered = Account.recover_message(
            encode_defunct(text=message), signature=signature
        )
        return recovered.lower() == address.lower()
    except Exception:
        return False
DEFAULT_HEADERS = {
    "Accept": "*/*",
    "Accept-Encoding": "gzip, deflate, br, zstd",
    "Accept-Language": "zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7,zh-CN;q=0.6",
    "Cache-Control": "no-cache",
    "Content-Type": "application/json",
    "Origin": "https://msu.io",
    "Pragma": "no-cache",
    "Priority": "u=1, i",
    "Referer": "https://msu.io/maplestoryn/gamestatus/ranking",
    "Sec-CH-UA": "\"Not(A:Brand\";v=\"8\", \"Chromium\";v=\"144\", \"Google Chrome\";v=\"144\"",
    "Sec-CH-UA-Mobile": "?0",
    "Sec-CH-UA-Platform": "\"Windows\"",
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-origin",
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/144.0.0.0 Safari/537.36"
    ),
}


def cleanup_expired_sessions():
    now = time.time()
    with session_lock:
        for sid, state in list(user_sessions.items()):
            created_at = state.get("created_at", 0)
            born_at = state.get("born_at", created_at)
            if (now - created_at > SESSION_TTL_SECONDS
                    or now - born_at > SESSION_MAX_LIFETIME_SECONDS):
                user_sessions.pop(sid, None)


def client_key():
    """Quota key for the caller: client IP, IPv6 grouped by /64."""
    ip = client_ip() or ""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if addr.version == 6:
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return ip


def reserve_session(old_sid):
    """Drop the caller's previous session and reserve a slot for a new one,
    all under one lock and before any outbound call. Returns (sid, None) or
    (None, (error, status))."""
    key = client_key()
    now = time.time()
    with session_lock:
        if old_sid:
            user_sessions.pop(old_sid, None)
        held = sum(1 for s in user_sessions.values() if s.get("client") == key)
        if held >= MAX_SESSIONS_PER_CLIENT:
            return None, ("Too many active sessions", 429)
        if len(user_sessions) >= MAX_SESSIONS:
            return None, ("Server busy", 503)
        sid = secrets.token_urlsafe(32)
        user_sessions[sid] = {
            "client": key, "pending": True, "signed_in": False,
            "created_at": now, "born_at": now,
        }
        return sid, None


def release_session(sid):
    with session_lock:
        user_sessions.pop(sid, None)


def update_session(sid, fields, refresh=False):
    """Update a live session under the lock. Returns False if it is gone
    (expired or finished meanwhile). refresh=True also moves created_at
    forward, but only for sessions that completed step 2."""
    with session_lock:
        state = user_sessions.get(sid)
        if state is None or state.get("pending"):
            return False
        state.update(fields)
        if refresh and state.get("signed_in"):
            state["created_at"] = time.time()
        return True


def session_gone():
    return jsonify({"success": False, "error": "Session expired or missing"}), 401


@functools.lru_cache(maxsize=None)
def _parse_rate(rate):
    # Exactly one limit per setting; "5/minute;100/hour" would otherwise
    # silently keep only the first part.
    parsed = parse_many(rate)
    if len(parsed) != 1:
        raise ValueError(f"expected exactly one rate limit, got {rate!r}")
    return parsed[0]


# Parse both limits at import so a malformed value stops the app at startup
# instead of failing every step-1 request.
_parse_rate(STEP1_PER_ADDRESS_LIMIT)
_parse_rate(STEP1_PER_ADDRESS_GLOBAL_LIMIT)


def step1_address_allowed(address):
    """Per-wallet caps on step 1, counted in the limiter's own storage.

    Call this only after reserve_session() succeeded, so a request that is
    refused before reaching msu.io never uses up a wallet's budget (the address
    is public, so that would let anyone lock a wallet out). The per-client
    bucket is hit first: a client over its own limit must not use up the
    shared one."""
    if not limiter.enabled:
        return True
    strategy = limiter.limiter
    return (
        strategy.hit(_parse_rate(STEP1_PER_ADDRESS_LIMIT),
                     "step1-address", address, client_key())
        and strategy.hit(_parse_rate(STEP1_PER_ADDRESS_GLOBAL_LIMIT),
                         "step1-address-global", address)
    )


# Cloudflare in front of msu.io sometimes answers a call from a datacenter IP
# (such as Railway's) with a challenge page (403, `cf-mitigated: challenge`)
# instead of the API reply. Such a call never reached msu.io, so sending it
# again is safe even for calls that spend a nonce or a one-time code. Nothing
# else is retried: a timeout or a 5xx may already have been processed upstream.
# Retries are few and spaced out, because a burst of calls makes Cloudflare
# challenge more of them.
CHALLENGE_RETRY_DELAYS = (0.4, 1.0)
# Bound at import so tests can stub it (they replace `login.time` with a clock).
_sleep = time.sleep
_ADDRESS_IN_PATH_RE = re.compile(r"0x[0-9a-fA-F]{40}")


def _endpoint_label(url):
    """The path of an outbound URL for logs: no query, wallet address masked."""
    return _ADDRESS_IN_PATH_RE.sub("{address}", urlparse(url).path)


def _is_edge_challenge(response):
    return response.headers.get("cf-mitigated", "").strip().lower() == "challenge"


def _upstream(send, url, cookies, headers, **kwargs):
    """Make one msu.io call with `send` (requests.post or requests.get).
    Returns (json, cookies, status), or (None, None, None) when there is no
    usable JSON reply."""
    merged_headers = dict(DEFAULT_HEADERS)
    if headers:
        merged_headers.update(headers)
    label = _endpoint_label(url)
    attempt = 0
    while True:
        attempt += 1
        try:
            response = send(
                url, cookies=cookies, headers=merged_headers,
                timeout=10, allow_redirects=False, **kwargs,
            )
        except Exception as e:
            # Log type only — exception args may echo URL fragments back to
            # caller-supplied input. Don't include {e} verbatim.
            logger.warning("outbound request failed: %s (%s)", type(e).__name__, label)
            return None, None, None
        if not _is_edge_challenge(response):
            break
        if attempt > len(CHALLENGE_RETRY_DELAYS):
            logger.warning("outbound request challenged by Cloudflare, giving up "
                           "after %d attempts (%s)", attempt, label)
            return None, None, None
        logger.info("outbound request challenged by Cloudflare, retrying "
                    "(%s, attempt %d)", label, attempt)
        _sleep(CHALLENGE_RETRY_DELAYS[attempt - 1])
    status = response.status_code
    try:
        parsed = response.json()
    except Exception as e:
        logger.warning("outbound request failed: %s (%s, HTTP %s)",
                       type(e).__name__, label, status)
        return None, None, None
    if attempt > 1:
        logger.info("outbound request passed on attempt %d (%s)", attempt, label)
    return parsed, response.cookies.get_dict(), status


def post_r(url, data, cookies=None, headers=None):
    """POST `data` as JSON to msu.io. See _upstream()."""
    return _upstream(requests.post, url, cookies, headers, json=data)


def get_r(url, cookies=None, headers=None):
    """GET from msu.io. See _upstream()."""
    return _upstream(requests.get, url, cookies, headers)


def merge_cookies(old_cookies, new_cookies):
    merged = dict(old_cookies or {})
    for key, value in (new_cookies or {}).items():
        if value is not None and value != "":
            merged[key] = value
    return merged


def read_nested(data, key):
    if isinstance(data, dict):
        if key in data:
            return data.get(key)
        nested = data.get("data")
        if isinstance(nested, dict):
            return nested.get(key)
    return None


def inject_manual_jwt(cookies, msu_wat=None, msu_wrt=None):
    updated = dict(cookies or {})
    if isinstance(msu_wat, str) and msu_wat.strip():
        updated["msu_wat"] = msu_wat.strip()
    if isinstance(msu_wrt, str) and msu_wrt.strip():
        updated["msu_wrt"] = msu_wrt.strip()
    return updated


def result_message(result):
    if isinstance(result, dict):
        msg = result.get("message")
        if isinstance(msg, str):
            return msg
    return ""


def extract_error_message(result, status_code=None):
    parts = []
    msg = result_message(result).strip()
    if msg:
        parts.append(msg)

    if isinstance(result, dict):
        details = result.get("details")
        if isinstance(details, list) and details and isinstance(details[0], dict):
            detail_code = details[0].get("code")
            if detail_code:
                parts.append(str(detail_code))
        code = result.get("code")
        if code is not None:
            parts.append(f"code {code}")

    if parts:
        # deduplicate while preserving order
        dedup = []
        seen = set()
        for p in parts:
            if p not in seen:
                seen.add(p)
                dedup.append(p)
        return " | ".join(dedup)

    if isinstance(status_code, int):
        return f"HTTP {status_code}"
    return "Unknown error"


_ERROR_CODE_RE = re.compile(r"[A-Za-z0-9_]{1,80}")


def upstream_error_codes(result):
    """The enum parts of an MSU error reply (detail codes and the numeric
    code), safe to log. The free-text message is left out, since it could
    echo request input."""
    if not isinstance(result, dict):
        return "no-json"
    codes = []
    for detail in result.get("details") or []:
        if isinstance(detail, dict):
            code = str(detail.get("code", ""))
            if _ERROR_CODE_RE.fullmatch(code):
                codes.append(code)
    if isinstance(result.get("code"), int):
        codes.append(f"code {result['code']}")
    return " | ".join(codes) or "-"


def is_error_result(result, status_code):
    if isinstance(status_code, int) and status_code >= 400:
        return True
    if isinstance(result, dict):
        code = result.get("code")
        if isinstance(code, int) and code != 0:
            return True
        msg = result_message(result).strip().lower()
        if "too many sign up request" in msg:
            return True
    return False


def is_mfa_required(result):
    """True when signin-wallet is asking for the account's MFA one-time code.

    MSU returns ACCOUNT_ERROR_CODE_REQUIRE_MFA_OTP (top-level code 7) when the
    wallet has Google Authenticator bound and no `mfaCode` was supplied, and a
    sibling MFA error (e.g. an invalid/expired code) when a wrong code was sent.
    Both mean "prompt the user for the code and retry", so we match any
    MFA/OTP-flavoured error detail rather than the exact enum."""
    if not isinstance(result, dict):
        return False
    details = result.get("details")
    if isinstance(details, list):
        for detail in details:
            if isinstance(detail, dict):
                code = str(detail.get("code", ""))
                if "MFA" in code or "OTP" in code:
                    return True
    msg = result_message(result).lower()
    return "mfa otp" in msg or "mfa_otp" in msg


def parse_mfa_code(data):
    """Pull the optional MFA one-time code from a request body and reduce it to
    bare digits (so pasted values like '123 456' still work). Returns "" when
    absent."""
    raw = data.get("mfa_code")
    if isinstance(raw, (str, int)):
        return re.sub(r"\D", "", str(raw))
    return ""


def friendly_mfa_error(result, status=None):
    """Turn an MSU MFA/OTP error into a Traditional-Chinese hint. The raw enums
    ("... | ACCOUNT_ERROR_CODE_ALREADY_USED_MFA_OTP_CODE | code 3") are unhelpful
    to end users, and reusing a one-time code is an easy mistake to make."""
    code = ""
    if isinstance(result, dict):
        for detail in (result.get("details") or []):
            if isinstance(detail, dict):
                c = str(detail.get("code", "")).upper()
                if "MFA" in c or "OTP" in c:
                    code = c
                    break
    raw = result_message(result).lower()
    if "ALREADY_USED" in code or "already used" in raw:
        return "這組驗證碼已經用過了，請等 Authenticator 跳下一組新碼再輸入"
    if "EXPIRE" in code or "expired" in raw:
        return "驗證碼已過期，請改用 Authenticator 上目前顯示的那組"
    if "LOCK" in code or "locked" in raw:
        return "驗證碼錯誤次數過多，帳號已暫時被鎖定，請稍後再試"
    if "REQUIRE_MFA_OTP" in code:
        return "請輸入 2FA 驗證碼"
    if (any(k in code for k in ("INVALID", "MISMATCH", "WRONG", "NOT_MATCH"))
            or "invalid" in raw or "not match" in raw):
        return "驗證碼不正確，請再確認一次"
    return "驗證碼不正確或已過期，請用 Authenticator 上目前顯示的那組再試一次"


WEBTOGAME_URL = "https://msu.io/maplestoryn/api/web/token/webtogame"
MFA_OTP_VERIFY_URL = "https://msu.io/api/mfa/otp/verify"
MFA_SERVICE_MSN_LAUNCH = "MFA_ENABLE_SERVICE_MSN_LAUNCH"


def verify_mfa_otp(otp_code, cookies, auth_jwt, service):
    """Verify a one-time code against MSU's dedicated MFA endpoint.

    The "MapleStory N Launch" 2FA gate isn't satisfied inline on webtogame: the
    official frontend first POSTs the code to /api/mfa/otp/verify, and on success
    the session is marked MFA-verified (carried back via cookies) so the next
    webtogame call goes through. Returns (verified, detail, response_cookies)."""
    headers = {}
    if auth_jwt:
        headers["Authorization"] = f"Bearer {auth_jwt}"
    body = {
        "mfaActionType": "MFA_ACTION_TYPE_VERIFY",
        "mfaEnableService": service,
        "otpCode": otp_code,
        "keepAfterVerified": False,
    }
    result, resp_cookies, status = post_r(
        MFA_OTP_VERIFY_URL, body, cookies, headers=headers or None
    )
    if isinstance(result, dict) and result.get("verified") is True:
        return True, "", (resp_cookies or {})
    limit = result.get("otpLimitInfo") if isinstance(result, dict) else None
    if isinstance(limit, dict) and limit.get("isLocked"):
        return False, "驗證碼錯誤次數過多，帳號已暫時被鎖定，請稍後再試", (resp_cookies or {})
    return False, friendly_mfa_error(result, status), (resp_cookies or {})


def collect_jwt_candidates(obj):
    candidates = []
    seen = set()

    def push(token):
        if token and token not in seen:
            seen.add(token)
            candidates.append(token)

    def walk(value):
        if isinstance(value, dict):
            for nested in value.values():
                walk(nested)
        elif isinstance(value, list):
            for nested in value:
                walk(nested)
        elif isinstance(value, str):
            for match in JWT_RE.finditer(value):
                push(match.group(1))

    walk(obj)
    return candidates


def verify_auth_jwt(jwt_token, cookies=None):
    if not isinstance(jwt_token, str) or not jwt_token:
        return False
    headers = {"Authorization": f"Bearer {jwt_token}"}
    result, _, status_code = post_r(
        "https://msu.io/maplestoryn/api/web/token/verify", {}, cookies, headers=headers
    )
    if status_code and status_code >= 400:
        return False
    address = read_nested(result, "address")
    return isinstance(address, str) and len(address) > 0


def pick_auth_jwt(candidates, cookies=None):
    for token in candidates:
        if verify_auth_jwt(token, cookies):
            return token
    return None


def refresh_web_token(cookies, auth_jwt=None):
    """
    Best-effort refresh call used by official frontend retry flow.
    It may return wat/wrt in body, and/or set cookies.
    """
    request_data = {}
    headers = {}
    if isinstance(auth_jwt, str) and auth_jwt:
        headers["Authorization"] = f"Bearer {auth_jwt}"

    result, refresh_cookies, _ = post_r(
        "https://msu.io/maplestoryn/api/web/token/refresh-web",
        request_data,
        cookies,
        headers=headers or None,
    )

    merged = merge_cookies(cookies, refresh_cookies)
    wat = read_nested(result, "wat") or read_nested(result, "msu_wat")
    wrt = read_nested(result, "wrt") or read_nested(result, "msu_wrt")
    merged = inject_manual_jwt(merged, msu_wat=wat, msu_wrt=wrt)
    return merged


@app.before_request
def _require_same_origin():
    """Reject state-changing requests whose Origin isn't same-host
    (or an explicit ALLOWED_ORIGINS entry). Defends against any future
    code change that loses CSRF protection by accident."""
    # RFC 7231 safe methods carry no state change, so they need no Origin.
    # HEAD in particular is what uptime monitors send; without it they see 403.
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    origin = request.headers.get("Origin", "")
    if not origin:
        return jsonify({"success": False, "error": "Missing Origin"}), 403
    try:
        origin_host = urlparse(origin).netloc.lower()
    except Exception:
        return jsonify({"success": False, "error": "Bad Origin"}), 403
    if origin_host == request.host.lower():
        return None
    if origin in ALLOWED_ORIGINS:
        return None
    return jsonify({"success": False, "error": "Origin not allowed"}), 403


@app.after_request
def _no_store_api(response):
    # Responses from /api/ carry session state; keep them out of caches.
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/launch', methods=['POST'])
@limiter.limit(RATE_LIMIT)
def launch():
    """Single endpoint that handles all the internal API calls."""
    reserved_sid = None  # step-1 slot; released unless step 1 succeeds
    try:
        cleanup_expired_sessions()

        request.get_data()  # raises 413 when the body exceeds MAX_CONTENT_LENGTH
        data = request.get_json(silent=True)
        if data is None:
            data = {}
        elif not isinstance(data, dict):
            return jsonify({"success": False, "error": "Invalid request body"}), 400
        public_address = data.get('address')
        signature1 = data.get('signature1')
        signature2 = data.get('signature2')
        try:
            step = int(data.get('step'))
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "Invalid step"}), 400

        # Step 1 accepts the address from the body and creates a fresh server
        # session. Steps 2-4 must present the session cookie issued at step 1;
        # the address is read from server state, never re-trusted from the body.
        if step == 1:
            if not isinstance(public_address, str) or not ADDRESS_RE.match(public_address.strip()):
                return jsonify({"success": False, "error": "Invalid wallet address"}), 400
            public_address = public_address.strip().lower()
            # Reserve the slot before any outbound call. This also drops the
            # session named by the caller's cookie, so a repeat step 1 from
            # the same browser replaces it.
            sid, refused = reserve_session(request.cookies.get(SESSION_COOKIE_NAME))
            if refused:
                return jsonify({"success": False, "error": refused[0]}), refused[1]
            reserved_sid = sid
            # Per-wallet limits count only requests that will reach msu.io; a
            # refusal here releases the reservation (see `finally`).
            if not step1_address_allowed(public_address):
                return jsonify({"success": False, "error": "Too many requests for this wallet"}), 429
            state = {}
            user_cookies = {}
            auth_jwt = None
            jwt_candidates = []
        else:
            sid = request.cookies.get(SESSION_COOKIE_NAME)
            with session_lock:
                state = user_sessions.get(sid) if sid else None
            if not state or state.get("pending"):
                return session_gone()
            public_address = state["address"]
            user_cookies = state.get("cookies", {})
            auth_jwt = state.get("auth_jwt")
            jwt_candidates = list(state.get("jwt_candidates", []))

        # Step 1: can-signin, account lookup, and get web message.
        if step == 1:
            # Follow official frontend call order.
            can_signin_result, can_signin_cookies, _ = post_r(
                "https://msu.io/maplestoryn/api/web/can-signin", {}
            )
            if can_signin_result is None:
                return jsonify({"success": False, "error": "Can't sign in"}), 400

            pre_cookies = merge_cookies(user_cookies, can_signin_cookies)

            # Best-effort account lookup; official frontend does this before requesting message.
            account_result, account_cookies, _ = get_r(
                f"https://msu.io/maplestoryn/api/web/account/{public_address}",
                pre_cookies,
            )
            pre_cookies = merge_cookies(pre_cookies, account_cookies)

            # Use the account profile's address (canonical casing) only when it
            # is a well-formed form of the address that was asked for.
            account_obj = account_result.get("account") if isinstance(account_result, dict) else None
            login_address = public_address
            if isinstance(account_obj, dict):
                upstream_address = account_obj.get("address")
                if (isinstance(upstream_address, str)
                        and ADDRESS_RE.fullmatch(upstream_address)
                        and upstream_address.lower() == public_address):
                    login_address = upstream_address

            request_data = {"address": login_address}
            result, message_cookies, _ = post_r(
                "https://msu.io/maplestoryn/api/web/message",
                request_data,
                pre_cookies,
            )
            pre_cookies = merge_cookies(pre_cookies, message_cookies)

            if not (result and "message" in result):
                reason = upstream_error_codes(result)
                logger.warning("web message refused: %s", reason)
                return jsonify({"success": False, "error": "Failed to get message"}), 400

            # Fill in the reserved session and bind it to the address. The
            # address is stored server-side so the client cannot pivot
            # to another user's session by changing the request body.
            with session_lock:
                reserved = user_sessions.get(sid)
                if reserved is None:
                    # Only cleanup_expired_sessions() can drop a pending
                    # reservation, i.e. it expired while msu.io was answering.
                    return session_gone()
                reserved.update({
                    "pending": False,
                    "address": public_address,
                    "cookies": pre_cookies,
                    "created_at": time.time(),
                    "auth_jwt": None,
                    "jwt_candidates": [],
                    "login_address": login_address,
                    "step1_message": result["message"],
                    "step3_message": None,
                })

            resp = make_response(jsonify(
                {"success": True, "message": result["message"], "login_address": login_address}
            ))
            resp.set_cookie(
                SESSION_COOKIE_NAME, sid,
                httponly=True, secure=COOKIE_SECURE, samesite="Strict",
                max_age=SESSION_TTL_SECONDS,
            )
            reserved_sid = None
            return resp

        # Step 2: signin-wallet
        elif step == 2:
            if not isinstance(signature1, str) or not SIGNATURE_RE.match(signature1.strip()):
                return jsonify({"success": False, "error": "Invalid signature1"}), 400
            signature1 = signature1.strip()

            # Verify the signature was produced by the session's wallet
            # over the exact message MSU asked us to sign at step 1.
            step1_message = state.get("step1_message")
            if not step1_message or not verify_signature(public_address, step1_message, signature1):
                return jsonify({"success": False, "error": "Signature does not match wallet"}), 403

            # Optional Google Authenticator / MFA one-time code. When the wallet
            # has 2FA bound, MSU's signin-wallet takes the TOTP as its `mfaCode`
            # string field; without it the API answers REQUIRE_MFA_OTP (code 7).
            # The frontend collects the code and replays this same step with it,
            # reusing the stored message + signature from the first attempt.
            mfa_code = parse_mfa_code(data)
            if mfa_code and not MFA_CODE_RE.match(mfa_code):
                return jsonify({
                    "success": True,
                    "mfa_required": True,
                    "step2_error": True,
                    "step2_error_detail": "驗證碼格式錯誤，請輸入 6 位數字",
                    "has_jwt": False,
                    "has_auth_jwt": False,
                })

            login_address = state.get("login_address") or public_address
            request_data = {
                "address": login_address,
                "signature": signature1,
                "walletType": "WALLET_TYPE_METAMASK",
            }
            if mfa_code:
                request_data["mfaCode"] = mfa_code
            result, cookies, status_code = post_r(
                "https://msu.io/maplestoryn/api/web/signin-wallet", request_data, user_cookies
            )

            if result is None:
                return jsonify({"success": False, "error": "Failed to sign in"}), 400

            # Store cookies for this user (og behavior + merge).
            merged = merge_cookies(user_cookies, cookies)
            step2_error = is_error_result(result, status_code)
            # When the only thing standing between us and a session is the 2FA
            # code, tell the frontend to prompt for it and replay this step.
            mfa_required = step2_error and is_mfa_required(result)

            # Fallback: if JWT is in body, capture it.
            msu_wat = (
                read_nested(result, "msu_wat")
                or read_nested(result, "wat")
                or read_nested(result, "accessToken")
                or read_nested(result, "access_token")
                or read_nested(result, "jwt")
                or read_nested(result, "token")
            )
            msu_wrt = (
                read_nested(result, "msu_wrt")
                or read_nested(result, "wrt")
                or read_nested(result, "refreshToken")
                or read_nested(result, "refresh_token")
            )
            merged = inject_manual_jwt(merged, msu_wat=msu_wat, msu_wrt=msu_wrt)
            jwt_candidates.extend(collect_jwt_candidates(result))
            if merged.get("msu_wat"):
                jwt_candidates.insert(0, merged.get("msu_wat"))
            if merged.get("msu_wrt"):
                jwt_candidates.append(merged.get("msu_wrt"))
            # keep unique & small list
            uniq = []
            seen = set()
            for token in jwt_candidates:
                if token and token not in seen:
                    seen.add(token)
                    uniq.append(token)
            # Cap is intentionally tight: each candidate triggers a verify
            # round-trip in pick_auth_jwt, so a wide regex match would
            # amplify one inbound call into many outbound msu.io calls.
            jwt_candidates = uniq[:MAX_JWT_CANDIDATES]

            # Do not issue extra auth requests when upstream Step2 is already an error.
            if not step2_error:
                if not auth_jwt and merged.get("msu_wat"):
                    auth_jwt = merged.get("msu_wat")
                if not auth_jwt:
                    auth_jwt = pick_auth_jwt(jwt_candidates, merged)
                merged = refresh_web_token(merged, auth_jwt=auth_jwt)
                if not auth_jwt and merged.get("msu_wat"):
                    auth_jwt = merged.get("msu_wat")

            # Only a successful sign-in marks the session signed in and keeps it
            # alive; a failed attempt must not extend its lifetime.
            fields = {
                "cookies": merged,
                "auth_jwt": auth_jwt,
                "jwt_candidates": jwt_candidates,
                "login_address": login_address,
            }
            if not step2_error:
                fields["signed_in"] = True
                fields["created_at"] = time.time()
            if not update_session(sid, fields):
                return session_gone()

            return jsonify(
                {
                    "success": True,
                    "has_jwt": bool(merged.get("msu_wat") or merged.get("msu_wrt")),
                    "has_auth_jwt": bool(auth_jwt),
                    "step2_error": step2_error,
                    "step2_error_detail": (
                        friendly_mfa_error(result, status_code)
                        if mfa_required else extract_error_message(result, status_code)
                    ),
                    "mfa_required": mfa_required,
                }
            )

        # Step 3: get game message
        elif step == 3:
            login_address = state.get("login_address") or public_address
            request_data = {"address": login_address}
            result, cookies, _ = post_r(
                "https://msu.io/maplestoryn/api/game/message", request_data, user_cookies
            )

            # Minimal JWT fix: merge step3 cookies as well.
            if cookies:
                merged = merge_cookies(user_cookies, cookies)
                if not auth_jwt and merged.get("msu_wat"):
                    auth_jwt = merged.get("msu_wat")
                merged = refresh_web_token(merged, auth_jwt=auth_jwt)
                if not auth_jwt and merged.get("msu_wat"):
                    auth_jwt = merged.get("msu_wat")
                if not update_session(sid, {
                    "cookies": merged,
                    "auth_jwt": auth_jwt,
                    "jwt_candidates": jwt_candidates,
                    "login_address": login_address,
                }, refresh=True):
                    return session_gone()
                user_cookies = merged

            if result and "message" in result:
                # Remember the exact message so we can verify signature2 at step 4.
                if not update_session(sid, {"step3_message": result["message"]}):
                    return session_gone()
                return jsonify({"success": True, "message": result["message"]})
            else:
                reason = upstream_error_codes(result)
                logger.warning("game message refused: %s", reason)
                return jsonify({"success": False, "error": "Failed to get game message"}), 400

        # Step 4: web to game token and generate launch command
        elif step == 4:
            # Optional manual tokens from the frontend. Check their shape first,
            # before anything is sent upstream.
            manual_tokens = {}
            for field in ("msu_wat", "jwt", "msu_wrt"):
                value = data.get(field)
                if not value:
                    continue
                if not isinstance(value, str) or not MANUAL_TOKEN_RE.fullmatch(value.strip()):
                    return jsonify({"success": False, "error": "Invalid token"}), 400
                manual_tokens[field] = value.strip()

            if not isinstance(signature2, str) or not SIGNATURE_RE.match(signature2.strip()):
                return jsonify({"success": False, "error": "Invalid signature2"}), 400
            signature2 = signature2.strip()

            step3_message = state.get("step3_message")
            if not step3_message or not verify_signature(public_address, step3_message, signature2):
                return jsonify({"success": False, "error": "Signature does not match wallet"}), 403

            # A second, independent 2FA gate ("MapleStory N Launch" in Account
            # Security) sits in front of webtogame. Unlike step 2's inline code,
            # its OTP is verified out-of-band: POST the code to /api/mfa/otp/verify
            # first, then a plain webtogame call succeeds. See verify_mfa_otp().
            mfa_code = parse_mfa_code(data)
            if mfa_code and not MFA_CODE_RE.match(mfa_code):
                return jsonify({
                    "success": True,
                    "mfa_required": True,
                    "step4_error_detail": "驗證碼格式錯誤，請輸入 6 位數字",
                })

            manual_msu_wat = manual_tokens.get("msu_wat") or manual_tokens.get("jwt")
            manual_msu_wrt = manual_tokens.get("msu_wrt")
            user_cookies = inject_manual_jwt(
                user_cookies, msu_wat=manual_msu_wat, msu_wrt=manual_msu_wrt
            )
            if isinstance(manual_msu_wat, str) and manual_msu_wat.strip():
                auth_jwt = manual_msu_wat.strip()
                if auth_jwt not in jwt_candidates:
                    jwt_candidates.insert(0, auth_jwt)
            # The manual token must not widen the candidate list past the cap.
            jwt_candidates = jwt_candidates[:MAX_JWT_CANDIDATES]
            # Establish ONE web token and use it consistently. Do NOT refresh
            # here: webtogame binds a "stored token" to the (verified) session
            # and rejects any newer issuance of it as MISMATCHED_STORED_TOKEN, so
            # rotating the token — or letting the Authorization header disagree
            # with the msu_wat cookie — breaks the launch flow. Pin the token on
            # the first step-4 call so the OTP retry presents the exact same one.
            token = (
                state.get("web_token")
                or user_cookies.get("msu_wat")
                or auth_jwt
                or pick_auth_jwt(jwt_candidates, user_cookies)
            )
            if not token:
                user_cookies = refresh_web_token(user_cookies, auth_jwt=None)
                token = user_cookies.get("msu_wat")
            auth_jwt = token
            if token:
                # keep the Bearer header and the msu_wat cookie the same token,
                # and pin it so a later retry reuses this exact issuance
                user_cookies = inject_manual_jwt(user_cookies, msu_wat=token)
                if not update_session(sid, {"web_token": token}):
                    return session_gone()

            # If the user supplied an OTP, clear the "MapleStory N Launch" gate
            # first via the dedicated verify endpoint. The verified state is bound
            # to the session (same sessionKey), so keep OUR token stable and only
            # adopt the non-token cookies the verify response returns.
            if mfa_code:
                verified, verify_detail, verify_cookies = verify_mfa_otp(
                    mfa_code, user_cookies, auth_jwt, MFA_SERVICE_MSN_LAUNCH
                )
                for name, value in (verify_cookies or {}).items():
                    if name != "msu_wat" and value:
                        user_cookies[name] = value
                if not verified:
                    return jsonify({
                        "success": True,
                        "mfa_required": True,
                        "step4_error_detail": verify_detail or "驗證碼不正確或已過期",
                    })

            headers = {}
            if auth_jwt:
                headers["Authorization"] = f"Bearer {auth_jwt}"

            request_data = {"signature": signature2}
            result, cookies, webtogame_status = post_r(
                WEBTOGAME_URL, request_data, user_cookies, headers=headers or None
            )

            # If JWT missing, try alternate verified candidates once.
            if (
                "Jwt is missing" in result_message(result)
                and jwt_candidates
            ):
                alt_auth = pick_auth_jwt(jwt_candidates, user_cookies)
                if alt_auth and alt_auth != auth_jwt:
                    auth_jwt = alt_auth
                    headers = {"Authorization": f"Bearer {auth_jwt}"}
                    result, cookies, webtogame_status = post_r(
                        WEBTOGAME_URL, request_data, user_cookies, headers=headers
                    )

            # Keep latest cookies for retry diagnostics.
            if cookies:
                merged = merge_cookies(user_cookies, cookies)
                if not update_session(sid, {
                    "cookies": merged,
                    "auth_jwt": auth_jwt,
                    "jwt_candidates": jwt_candidates,
                }, refresh=True):
                    return session_gone()

            gt = read_nested(result, "gt")
            if isinstance(gt, str) and GT_RE.fullmatch(gt):
                command = (
                    f"msul://launch/ -mode:launch -game:'106690@d811' "
                    f"-passarg:'{{\"gt\":\"{gt}\"}}' "
                    "-position:'GameWeb|https://msu.io/maplestoryn/' "
                    f"-architectureplatform:'none' -timestamp:{int(time.time())} -language:'en-US'"
                )

                # Clean up stored cookies. If the session is already gone it
                # expired or finished in another request.
                with session_lock:
                    finished = user_sessions.pop(sid, None)
                if finished is None:
                    return session_gone()

                resp = make_response(jsonify({"success": True, "command": command}))
                resp.delete_cookie(SESSION_COOKIE_NAME)
                return resp
            elif is_mfa_required(result):
                # "MapleStory N Launch" 2FA. Leave the session intact (the
                # stored game message + signature are reused) so the frontend
                # can resubmit this step with a fresh OTP.
                return jsonify({
                    "success": True,
                    "mfa_required": True,
                    "step4_error_detail": extract_error_message(result),
                })
            else:
                error_msg = extract_error_message(result)
                reason = upstream_error_codes(result)
                logger.warning("webtogame refused: HTTP %s, %s", webtogame_status, reason)
                return jsonify({"success": False, "error": f"Failed to get game token: {error_msg}"}), 400

        else:
            return jsonify({"success": False, "error": "Invalid step"}), 400

    except HTTPException:
        # e.g. 413 for an oversized body; let Flask answer with the right status.
        raise
    except Exception:
        # Hide internals from the client; surface a correlation ID so an
        # operator can look the full traceback up in server logs.
        error_id = secrets.token_hex(8)
        logger.exception("launch failed [id=%s]", error_id)
        return jsonify({"success": False, "error": "Internal error", "id": error_id}), 500
    finally:
        # Any step-1 failure (return, error, exception) gives the slot back.
        if reserved_sid:
            release_session(reserved_sid)


if __name__ == '__main__':
    host = '127.0.0.1'
    port = 51222
    try:
        from waitress import serve
        print(f" * Serving with waitress on http://{host}:{port}")
        serve(app, host=host, port=port)
    except ImportError:
        print(" * waitress not installed, falling back to Flask (debug off)")
        print("   pip install waitress  # recommended for production")
        app.run(host=host, port=port, debug=False, use_reloader=False)
