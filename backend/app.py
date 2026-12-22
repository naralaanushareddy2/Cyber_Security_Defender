import os
import re
import json
import time
import socket
import secrets
import ipaddress
import threading
from urllib.parse import unquote_plus
from flask import Flask, request, jsonify, Response, stream_with_context
from flask_cors import CORS

from database import (
    init_db,
    server_now,
    log_request,
    check_rate_limit,
    get_blocked_ip_record,
    block_ip,
    update_blocked_ip_analysis,
    unblock_ip,
    get_dashboard_stats,
    get_recent_logs,
    get_blocked_ips,
    get_soc_snapshot,
    register_user,
    login_user,
    get_user_profile_and_tx,
    process_user_transaction,
    search_user_transactions,
    get_all_users_for_admin,
    set_user_account_status,
    normalize_threat_category,
)
from ai_analyst import analyze_threat, build_instant_fallback

app = Flask(__name__)
CORS(
    app,
    origins="*",
    allow_headers=["Content-Type", "X-Forwarded-For", "Authorization", "X-Admin-Token"],
    methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
)

# Check XSS and Directory Traversal before SQLi so quotes inside <script>alert('xss')</script>
# are accurately tagged as XSS rather than SQL Injection.
MALICIOUS_PATTERNS = [
    (
        r"(<script[^>]*>|javascript:|onerror\s*=|onload\s*=|alert\s*\(|document\.cookie)",
        "XSS",
    ),
    (
        r"(\.\./|\.\.\\|/etc/passwd|cmd\.exe)",
        "Directory Traversal",
    ),
    (
        r"(union\s+(all\s+)?select|drop\s+table|insert\s+into|delete\s+from|\bor\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'\s*(or|and)\b|;\s*--|'\s*--|--\s*$)",
        "SQL Injection",
    ),
]


# --- LAN IP Discovery & Admin Exemption ---

def detect_lan_ips():
    ips = []
    # Primary: ask OS routing table which local IPv4 connects outward (no traffic actually sent)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            primary_ip = s.getsockname()[0]
            if primary_ip and not primary_ip.startswith(("127.", "169.254.")):
                ips.append(primary_ip)
    except OSError:
        pass

    # Fallback: enumerate host interface IPv4 addresses
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if ip not in ips and not ip.startswith(("127.", "169.254.")):
                ips.append(ip)
    except OSError:
        pass

    return ips or ["127.0.0.1"]


LAN_IPS = detect_lan_ips()
HOST_LAN_IP = LAN_IPS[0]

_extra_exempt = {
    ip.strip()
    for ip in os.getenv("ADMIN_EXEMPT_IPS", "").split(",")
    if ip.strip()
}
EXEMPT_HOST_IPS = {"127.0.0.1", "::1", *LAN_IPS, *_extra_exempt}

# Issued to authenticated ADMIN users so remote admin unlocks remain possible
_admin_tokens_lock = threading.Lock()
_admin_tokens = set()


def issue_admin_token():
    token = secrets.token_urlsafe(32)
    with _admin_tokens_lock:
        _admin_tokens.add(token)
    return token


def is_valid_admin_token(token):
    if not token:
        return False
    with _admin_tokens_lock:
        return token in _admin_tokens


# --- Real-Time SOC SSE Broadcaster ---

_soc_condition = threading.Condition()
_soc_version = 0


def notify_soc_change():
    global _soc_version
    with _soc_condition:
        _soc_version += 1
        _soc_condition.notify_all()


def trigger_ai_analysis_async(ip_address, reason, endpoint, payload_sample="", threat_category="Manual Block"):
    def worker():
        report = analyze_threat(
            ip_address=ip_address,
            reason=reason,
            endpoint=endpoint,
            payload_sample=payload_sample,
            threat_category=threat_category,
        )
        update_blocked_ip_analysis(ip_address, report)
        notify_soc_change()

    threading.Thread(target=worker, daemon=True).start()


def get_client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"


def is_valid_ip(ip_str):
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


def is_admin_authorized():
    token = request.headers.get("X-Admin-Token") or request.args.get("token")
    if is_valid_admin_token(token):
        return True
    # Only trust direct host/loopback connections when no spoofed X-Forwarded-For is present
    has_spoofed_xff = bool(request.headers.get("X-Forwarded-For", "").strip())
    if not has_spoofed_xff and (request.remote_addr in EXEMPT_HOST_IPS):
        return True
    return False


def build_blocked_response(client_ip, threat_category, reason, timestamp):
    return jsonify({
        "blocked": True,
        "status": "blocked",
        "ip": client_ip,
        "ip_address": client_ip,
        "threat": threat_category,
        "threat_category": threat_category,
        "reason": reason,
        "timestamp": timestamp,
        "message": f"Access Denied — IP {client_ip} is blocked by SafeVault WAF ({threat_category}).",
    }), 403


def _network_metadata():
    return {
        "host_ip": HOST_LAN_IP,
        "lan_ips": LAN_IPS,
        "frontend_url": f"http://{HOST_LAN_IP}:5173",
        "backend_url": f"http://{HOST_LAN_IP}:5000",
        "exempt_host_ips": sorted(EXEMPT_HOST_IPS),
    }


# --- Zero-Delay WAF Middleware ---

@app.before_request
def firewall_guard():
    # Always allow CORS preflight, root healthcheck, and favicon
    if request.method == "OPTIONS" or request.path in ("/", "/favicon.ico", "/api/network-info"):
        return None

    client_ip = get_client_ip()
    endpoint = request.path
    method = request.method

    # Exempt ONLY explicit admin/host IP or authenticated admin tokens for SOC & Admin control routes.
    # No blanket LAN IP skips: friends on 192.168.x.x / 10.x.x.x are strictly inspected and blocked!
    if endpoint.startswith("/api/admin") or endpoint.startswith("/api/soc"):
        if is_admin_authorized():
            return None
        # Non-admin / external blocked IPs cannot tamper with SOC or Admin routes
        blocked_rec = get_blocked_ip_record(client_ip)
        if blocked_rec:
            log_request(client_ip, endpoint, method, "BLOCKED", blocked_rec["threat_type"])
            notify_soc_change()
            return build_blocked_response(
                client_ip,
                blocked_rec["threat_type"],
                blocked_rec["reason"],
                blocked_rec["blocked_at"],
            )
        return jsonify({
            "status": "error",
            "message": "Admin authorization required for SOC/Admin controls.",
        }), 401

    # 1. Instant blocked_ips check at the very top of middleware
    blocked_rec = get_blocked_ip_record(client_ip)
    if blocked_rec:
        log_request(client_ip, endpoint, method, "BLOCKED", blocked_rec["threat_type"])
        notify_soc_change()
        return build_blocked_response(
            client_ip,
            blocked_rec["threat_type"],
            blocked_rec["reason"],
            blocked_rec["blocked_at"],
        )

    # 2. Inspect query string, body, and form fields for XSS / Directory Traversal / SQL Injection
    decoded_query = unquote_plus(request.query_string.decode("utf-8", errors="ignore"))
    body_text = request.get_data(as_text=True, cache=True) or ""
    form_text = " ".join(f"{k}={v}" for k, v in request.form.items()) if request.form else ""
    raw_payload = f"{decoded_query} {body_text} {form_text}"

    for pattern, threat_category in MALICIOUS_PATTERNS:
        if re.search(pattern, raw_payload, re.IGNORECASE):
            reason = f"{threat_category} payload detected on {endpoint}"
            instant_report = build_instant_fallback(client_ip, reason, endpoint, threat_category)
            rec = block_ip(client_ip, reason, instant_report, threat_type=threat_category)
            log_request(client_ip, endpoint, method, "BLOCKED", threat_category)
            notify_soc_change()
            trigger_ai_analysis_async(
                client_ip,
                reason,
                endpoint,
                payload_sample=raw_payload[:200],
                threat_category=threat_category,
            )
            return build_blocked_response(client_ip, threat_category, reason, rec["blocked_at"])

    # 3. Check rolling 10-second burst rate limit (max 20 requests in 10s)
    if check_rate_limit(client_ip, limit=20, window=10):
        threat_category = "Rate Limit / DDoS"
        reason = "Rate Limit / DDoS burst exceeded (>20 reqs in 10s)"
        instant_report = build_instant_fallback(client_ip, reason, endpoint, threat_category)
        rec = block_ip(client_ip, reason, instant_report, threat_type=threat_category)
        log_request(client_ip, endpoint, method, "BLOCKED", threat_category)
        notify_soc_change()
        trigger_ai_analysis_async(
            client_ip,
            reason,
            endpoint,
            threat_category=threat_category,
        )
        return build_blocked_response(client_ip, threat_category, reason, rec["blocked_at"])

    # 4. Safe traffic -> Log as Normal Traffic and allow
    log_request(client_ip, endpoint, method, "ALLOWED", "Normal Traffic")
    notify_soc_change()
    return None


# --- Public / Utility Routes ---

@app.route("/")
def index():
    return jsonify({
        "service": "SafeVault Bank & Cyber Security Defender API",
        "status": "Running",
        "server_time": server_now(),
        **_network_metadata(),
    })


@app.route("/favicon.ico")
def favicon():
    return "", 204


@app.route("/api/network-info", methods=["GET"])
def network_info():
    return jsonify(_network_metadata())


@app.route("/api/data", methods=["GET"])
def api_data():
    query = request.args.get("q", "").strip()
    return jsonify({
        "status": "ok",
        "message": "SafeVault WAF inspection passed.",
        "client_ip": get_client_ip(),
        "query": query,
        "timestamp": server_now(),
    })


# --- Authentication Routes ---

@app.route("/api/auth/register", methods=["POST"])
def auth_register():
    data = request.get_json(silent=True) or {}
    full_name = (data.get("full_name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    phone = (data.get("phone") or "").strip()
    address = (data.get("address") or "").strip()

    if not full_name or not email or not password:
        return jsonify({"status": "error", "message": "Full name, email, and password are required."}), 400

    res = register_user(full_name, email, password, phone, address)
    if not res["success"]:
        return jsonify({"status": "error", "message": res["error"]}), 400

    user = login_user(email, password)
    notify_soc_change()
    return jsonify({"status": "success", "user": user})


@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    user = login_user(email, password)
    if not user:
        return jsonify({"status": "error", "message": "Invalid email or password."}), 401

    payload = {"status": "success", "user": user}
    if user.get("role") == "ADMIN":
        payload["admin_token"] = issue_admin_token()
    return jsonify(payload)


# --- SafeVault Bank Customer Endpoints (Zero-Delay Atomic Sync) ---

@app.route("/api/bank/account", methods=["GET"])
def bank_account_query():
    user_id = request.args.get("user_id", type=int)
    if not user_id:
        return jsonify({"status": "error", "message": "user_id query parameter is required."}), 400
    data = get_user_profile_and_tx(user_id)
    if not data:
        return jsonify({"status": "error", "message": "User not found."}), 404
    return jsonify({"status": "success", **data})


@app.route("/api/bank/account/<int:user_id>", methods=["GET"])
@app.route("/api/bank/profile/<int:user_id>", methods=["GET"])
def bank_profile(user_id):
    data = get_user_profile_and_tx(user_id)
    if not data:
        return jsonify({"status": "error", "message": "User not found."}), 404
    return jsonify({"status": "success", **data})


def _handle_bank_tx(tx_type_override=None):
    data = request.get_json(silent=True) or {}
    user_id = data.get("user_id")
    tx_type = (tx_type_override or data.get("type") or "").strip().upper()
    note = (data.get("note") or "").strip()

    try:
        user_id = int(user_id)
    except (TypeError, ValueError):
        return jsonify({"status": "error", "message": "Valid user_id is required."}), 400

    try:
        amount = float(data.get("amount", 0))
    except (TypeError, ValueError):
        return jsonify({"status": "error", "message": "Invalid amount."}), 400

    result = process_user_transaction(user_id, tx_type, amount, note)
    if not result["success"]:
        status_code = result.get("http_status", 400)
        return jsonify({
            "status": "error",
            "account_frozen": bool(result.get("account_frozen")),
            "account_status": result.get("account_status"),
            "balance": result.get("balance"),
            "message": result["error"],
        }), status_code

    notify_soc_change()
    return jsonify({
        "status": result["account_status"],
        "ok": True,
        "account_status": result["account_status"],
        "message": f"{tx_type.title()} of ₹{amount:,.2f} completed successfully.",
        "balance": result["balance"],
        "user": result["user"],
        "transactions": result["transactions"],
        "transaction": result["transaction"],
        "timestamp": result["timestamp"],
    })


@app.route("/api/bank/deposit", methods=["POST"])
def bank_deposit():
    return _handle_bank_tx("DEPOSIT")


@app.route("/api/bank/withdraw", methods=["POST"])
def bank_withdraw():
    return _handle_bank_tx("WITHDRAW")


@app.route("/api/bank/transaction", methods=["POST"])
def bank_transaction():
    return _handle_bank_tx()


@app.route("/api/bank/search", methods=["GET"])
def bank_search():
    user_id = request.args.get("user_id", type=int)
    query = request.args.get("q", "").strip()
    if not user_id:
        return jsonify({"status": "error", "message": "user_id is required"}), 400
    transactions = search_user_transactions(user_id, query)
    return jsonify({"status": "success", "transactions": transactions})


# --- Real-Time SOC Live Feed & SSE Stream ---

@app.route("/api/soc/live", methods=["GET"])
def soc_live():
    snapshot = get_soc_snapshot(log_limit=60)
    snapshot["network"] = _network_metadata()
    return jsonify(snapshot)


@app.route("/api/soc/stream", methods=["GET"])
def soc_stream():
    def event_stream():
        last_sent_version = -1
        while True:
            with _soc_condition:
                if _soc_version == last_sent_version:
                    _soc_condition.wait(timeout=15.0)
                current_version = _soc_version

            if current_version == last_sent_version:
                # Heartbeat keeps SSE alive without querying MySQL
                yield ": keepalive\n\n"
                continue

            # Tiny coalesce window so rapid DDoS floods still stream smoothly in real time
            if last_sent_version != -1:
                time.sleep(0.06)
                with _soc_condition:
                    current_version = _soc_version

            try:
                snapshot = get_soc_snapshot(log_limit=60)
                snapshot["network"] = _network_metadata()
                last_sent_version = current_version
                yield f"data: {json.dumps(snapshot)}\n\n"
            except GeneratorExit:
                break
            except Exception as exc:
                yield f"event: error\ndata: {json.dumps({'error': str(exc)})}\n\n"
                time.sleep(1.0)

    headers = {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache, no-transform",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no",
    }
    return Response(stream_with_context(event_stream()), headers=headers)


# --- Admin Account Control & IP Management Endpoints ---

@app.route("/api/admin/users", methods=["GET"])
def admin_users():
    return jsonify(get_all_users_for_admin())


@app.route("/api/admin/users/status", methods=["POST"])
def admin_user_status():
    data = request.get_json(silent=True) or {}
    user_id = data.get("user_id")
    raw_status = (data.get("account_status") or "").strip().upper()
    if not user_id or raw_status not in ("ACTIVE", "FROZEN", "BLOCKED"):
        return jsonify({
            "status": "error",
            "message": "Valid user_id and status (ACTIVE / FROZEN) required.",
        }), 400

    canonical, updated = set_user_account_status(user_id, raw_status)
    if not updated:
        return jsonify({"status": "error", "message": "Customer account not found."}), 404

    notify_soc_change()
    return jsonify({
        "status": "success",
        "account_status": canonical,
        "message": f"Account status updated to {canonical}.",
        "users": get_all_users_for_admin(),
    })


@app.route("/api/admin/stats", methods=["GET"])
def admin_stats():
    return jsonify(get_dashboard_stats())


@app.route("/api/admin/logs", methods=["GET"])
def admin_logs():
    return jsonify(get_recent_logs(limit=60))


@app.route("/api/admin/blocked", methods=["GET"])
def admin_blocked():
    return jsonify(get_blocked_ips())


@app.route("/api/admin/block", methods=["POST"])
def admin_block_manual():
    data = request.get_json(silent=True) or {}
    ip_to_block = (data.get("ip_address") or data.get("ip") or "").strip()
    if not ip_to_block or not is_valid_ip(ip_to_block):
        return jsonify({"status": "error", "message": "Enter a valid IPv4 or IPv6 address."}), 400

    threat_category = normalize_threat_category(data.get("threat_type") or "Manual Block")
    reason = (data.get("reason") or f"Manually blocked by SafeVault Admin ({threat_category})").strip()

    instant_report = build_instant_fallback(ip_to_block, reason, "/admin/manual-block", threat_category)
    rec = block_ip(ip_to_block, reason, instant_report, threat_type=threat_category)
    log_request(ip_to_block, "/admin/manual-block", "ADMIN", "BLOCKED", threat_category)
    notify_soc_change()
    trigger_ai_analysis_async(
        ip_to_block,
        reason,
        "/admin/manual-block",
        threat_category=threat_category,
    )

    return jsonify({
        "status": "success",
        "message": f"IP {ip_to_block} blocked immediately.",
        "record": rec,
        "blocked_ips": get_blocked_ips(),
    })


@app.route("/api/admin/unblock", methods=["POST"])
def admin_unblock():
    data = request.get_json(silent=True) or {}
    ip_to_unblock = (data.get("ip_address") or data.get("ip") or "").strip()
    if not ip_to_unblock:
        return jsonify({"status": "error", "message": "ip_address is required."}), 400

    unblock_ip(ip_to_unblock)
    notify_soc_change()
    return jsonify({
        "status": "success",
        "message": f"Unblocked {ip_to_unblock}",
        "blocked_ips": get_blocked_ips(),
    })


def print_startup_banner():
    print("=" * 64)
    print("  SafeVault Digital Bank — Cyber Security Defender WAF")
    print("=" * 64)
    print(f"  Local Backend API      : http://127.0.0.1:5000")
    print(f"  LAN Backend API        : http://{HOST_LAN_IP}:5000")
    print(f"  Share URL with Friends : http://{HOST_LAN_IP}:5173")
    if len(LAN_IPS) > 1:
        print(f"  Other Detected IPs     : {', '.join(LAN_IPS[1:])}")
    print(f"  Admin/Host Exempt IPs  : {', '.join(sorted(EXEMPT_HOST_IPS))}")
    print("  Note: LAN attacker IPs are NOT exempted & block in <1ms.")
    print("=" * 64)


if __name__ == "__main__":
    init_db()
    print_startup_banner()
    app.run(host="0.0.0.0", port=5000, threaded=True, debug=False)
