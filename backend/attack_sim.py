import sys
import time
import requests

DEFAULT_BASE_URL = "http://127.0.0.1:5000"


def _make_headers(attacker_ip=None, spoof=True):
    if spoof and attacker_ip:
        return {"X-Forwarded-For": attacker_ip}
    return {}


def simulate_burst_attack(base_url=DEFAULT_BASE_URL, total_requests=100, attacker_ip="203.0.113.45", spoof=True):
    """
    Sends rapid requests in under 10 seconds to trigger the firewall's
    rolling rate limiter (limit: 20 reqs/10s) and async Gemini AI threat analysis.
    """
    target = f"{base_url.rstrip('/')}/api/data"
    label_ip = attacker_ip if spoof else "real device LAN IP"
    print(f"[Rate Limit / DDoS] Targeting {target} ({total_requests} reqs) from {label_ip}...\n")
    headers = _make_headers(attacker_ip, spoof)

    allowed_count = 0
    blocked_count = 0
    first_block_info = None
    start_time = time.time()

    with requests.Session() as session:
        for i in range(1, total_requests + 1):
            try:
                response = session.get(target, headers=headers, timeout=3)
                if response.status_code == 200:
                    allowed_count += 1
                    status_label = "200 ALLOWED"
                elif response.status_code == 403:
                    blocked_count += 1
                    try:
                        body = response.json()
                    except ValueError:
                        body = {}
                    cat = body.get("threat_category") or body.get("threat") or "Blocked"
                    if first_block_info is None:
                        first_block_info = body
                    status_label = f"403 BLOCKED ({cat})"
                else:
                    status_label = f"{response.status_code} OTHER"

                if i <= 5 or i in (20, 21, 22, 50, 100):
                    print(f"Request #{i:03d} -> {status_label}")
            except requests.RequestException as e:
                print(f"Request #{i:03d} -> Error: {e}")

            time.sleep(0.05)

    elapsed = round(time.time() - start_time, 2)
    print("\n--- Burst Simulation Complete ---")
    print(f"Time Elapsed : {elapsed}s")
    print(f"Allowed (200): {allowed_count}")
    print(f"Blocked (403): {blocked_count}")
    if first_block_info:
        print(f"Blocked IP   : {first_block_info.get('ip') or first_block_info.get('ip_address')}")
        print(f"Reason       : {first_block_info.get('reason')}")
        print(f"Timestamp    : {first_block_info.get('timestamp')}")


def simulate_payload_attacks(base_url=DEFAULT_BASE_URL, spoof=True):
    """Tests instant signature blocking for SQL Injection, XSS, and Directory Traversal."""
    attacks = [
        ("SQL Injection", "198.51.100.14", {"q": "' OR '1'='1' --"}),
        ("XSS", "198.51.100.22", {"q": "<script>alert('hacked')</script>"}),
        ("Directory Traversal", "198.51.100.39", {"q": "../../etc/passwd"}),
    ]
    target = f"{base_url.rstrip('/')}/api/data"
    for name, ip, params in attacks:
        try:
            res = requests.get(
                target,
                params=params,
                headers=_make_headers(ip, spoof),
                timeout=3,
            )
            try:
                body = res.json()
                detail = f"{body.get('threat_category') or body.get('threat')} | {body.get('reason') or body.get('message')}"
                ts = body.get("timestamp", "")
            except ValueError:
                detail = res.text[:80] or "OK"
                ts = ""
            shown_ip = ip if spoof else "real IP"
            print(f"[{name}] ({shown_ip}) -> HTTP {res.status_code} | {detail} {f'@ {ts}' if ts else ''}")
        except requests.RequestException as e:
            print(f"[{name}] Error: {e}")


if __name__ == "__main__":
    args = [a for a in sys.argv[1:]]
    spoof_mode = True
    if "--no-spoof" in args:
        spoof_mode = False
        args.remove("--no-spoof")

    mode = args[0].lower() if len(args) >= 1 else "burst"
    base_url = args[1] if len(args) >= 2 else DEFAULT_BASE_URL

    if mode == "payload":
        simulate_payload_attacks(base_url=base_url, spoof=spoof_mode)
    elif mode == "all":
        simulate_payload_attacks(base_url=base_url, spoof=spoof_mode)
        print()
        simulate_burst_attack(base_url=base_url, spoof=spoof_mode)
    else:
        simulate_burst_attack(base_url=base_url, spoof=spoof_mode)
