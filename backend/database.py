import os
import time
import random
import hashlib
from datetime import datetime
import mysql.connector
from mysql.connector import pooling
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"), override=True)

db_pool = pooling.MySQLConnectionPool(
    pool_name="cyber_defender_pool",
    pool_size=20,
    pool_reset_session=False,
    host=os.getenv("DB_HOST", "localhost"),
    user=os.getenv("DB_USER", "root"),
    password=os.getenv("DB_PASSWORD", ""),
    database=os.getenv("DB_NAME", "cyber_defender"),
)


def get_db_connection():
    conn = db_pool.get_connection()
    conn.ping(reconnect=True, attempts=2, delay=0)
    if conn.in_transaction:
        conn.rollback()
    conn.autocommit = False
    return conn


def _begin_tx(conn):
    if not conn.in_transaction:
        conn.start_transaction()


def hash_password(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def server_now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _fmt_ts(val):
    if hasattr(val, "strftime"):
        return val.strftime("%Y-%m-%d %H:%M:%S")
    return str(val or server_now())


def normalize_threat_category(raw_threat):
    if not raw_threat:
        return "Normal Traffic"
    text = str(raw_threat).strip()
    low = text.lower()
    if low in ("none", "normal", "normal traffic", "clean", "allowed"):
        return "Normal Traffic"
    if "sql" in low or "sqli" in low:
        return "SQL Injection"
    if "xss" in low or "cross-site" in low or "script" in low:
        return "XSS"
    if "rate" in low or "ddos" in low or "burst" in low or "flood" in low:
        return "Rate Limit / DDoS"
    if "traversal" in low or "directory" in low:
        return "Directory Traversal"
    if "manual" in low:
        return "Manual Block"
    if "blacklist" in low:
        return "Blocked IP"
    return text


def normalize_account_status(status_val):
    if not status_val:
        return "ACTIVE"
    s = str(status_val).strip().upper()
    if s == "ACTIVE":
        return "ACTIVE"
    if s in ("FROZEN", "BLOCKED", "LOCKED", "SUSPENDED"):
        return "FROZEN"
    return s


def _ensure_column(cursor, table_name, column_name, definition):
    cursor.execute(f"SHOW COLUMNS FROM `{table_name}` LIKE %s", (column_name,))
    if not cursor.fetchall():
        cursor.execute(f"ALTER TABLE `{table_name}` ADD COLUMN `{column_name}` {definition}")


def _ensure_index(cursor, table_name, index_name, columns_sql):
    cursor.execute(f"SHOW INDEX FROM `{table_name}` WHERE Key_name = %s", (index_name,))
    if not cursor.fetchall():
        cursor.execute(f"CREATE INDEX `{index_name}` ON `{table_name}` ({columns_sql})")


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        _begin_tx(conn)

        # 1. Security / WAF Tables
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS traffic_logs (
                id INT AUTO_INCREMENT PRIMARY KEY,
                ip_address VARCHAR(45) NOT NULL,
                endpoint VARCHAR(255) NOT NULL,
                method VARCHAR(10) NOT NULL,
                status VARCHAR(20) NOT NULL,
                threat_type VARCHAR(100) DEFAULT 'Normal Traffic',
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS rate_tracker (
                id INT AUTO_INCREMENT PRIMARY KEY,
                ip_address VARCHAR(45) NOT NULL,
                request_time DOUBLE NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INT AUTO_INCREMENT PRIMARY KEY,
                ip_address VARCHAR(45) NOT NULL UNIQUE,
                reason VARCHAR(255) NOT NULL,
                threat_type VARCHAR(100) NOT NULL DEFAULT 'Manual Block',
                ai_analysis TEXT,
                blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # 2. Multi-User Bank Accounts Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INT AUTO_INCREMENT PRIMARY KEY,
                full_name VARCHAR(100) NOT NULL,
                email VARCHAR(120) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                phone VARCHAR(20) DEFAULT '',
                address VARCHAR(255) DEFAULT '',
                account_number VARCHAR(30) NOT NULL UNIQUE,
                balance DECIMAL(12, 2) NOT NULL DEFAULT 50000.00,
                account_status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
                role VARCHAR(20) NOT NULL DEFAULT 'USER',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # 3. User-Linked Bank Transactions Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_transactions (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL,
                tx_type VARCHAR(20) NOT NULL,
                amount DECIMAL(12, 2) NOT NULL,
                note VARCHAR(255) DEFAULT '',
                balance_after DECIMAL(12, 2) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)

        # Safe migrations for pre-existing databases (preserves all data)
        _ensure_column(
            cursor,
            "blocked_ips",
            "threat_type",
            "VARCHAR(100) NOT NULL DEFAULT 'Manual Block' AFTER reason",
        )
        _ensure_index(cursor, "rate_tracker", "idx_rate_ip_time", "ip_address, request_time")
        _ensure_index(cursor, "user_transactions", "idx_tx_user_id", "user_id, id")
        _ensure_index(cursor, "traffic_logs", "idx_logs_status", "status")

        # Seed default Admin & Demo Customer if users table is empty
        cursor.execute("SELECT COUNT(*) FROM users")
        if cursor.fetchone()[0] == 0:
            now_ts = server_now()
            cursor.execute(
                """
                INSERT INTO users (full_name, email, password_hash, phone, address, account_number, balance, account_status, role, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    "Bank Security Admin",
                    "admin@safevault.com",
                    hash_password("admin123"),
                    "+91 90000 00001",
                    "SafeVault HQ, Hyderabad",
                    "SVB-ADMIN-0001",
                    0.00,
                    "ACTIVE",
                    "ADMIN",
                    now_ts,
                ),
            )

            cursor.execute(
                """
                INSERT INTO users (full_name, email, password_hash, phone, address, account_number, balance, account_status, role, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    "Anusha Reddy",
                    "anusha@safevault.com",
                    hash_password("anusha123"),
                    "+91 98765 43210",
                    "Hitech City, Hyderabad, Telangana",
                    "SVB-2026-8841",
                    50000.00,
                    "ACTIVE",
                    "USER",
                    now_ts,
                ),
            )
            demo_user_id = cursor.lastrowid
            cursor.execute(
                """
                INSERT INTO user_transactions (user_id, tx_type, amount, note, balance_after, created_at)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (demo_user_id, "DEPOSIT", 50000.00, "Initial Account Opening Deposit", 50000.00, now_ts),
            )

        conn.commit()
        print("All SafeVault Bank & Cyber Security Defender tables initialized successfully.")
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


# --- Security / WAF Functions ---

def log_request(ip_address, endpoint, method, status, threat_type="Normal Traffic"):
    clean_threat = normalize_threat_category(threat_type)
    now_ts = server_now()
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            INSERT INTO traffic_logs (ip_address, endpoint, method, status, threat_type, timestamp)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (ip_address, endpoint[:255], method[:10], status[:20], clean_threat[:100], now_ts),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


def check_rate_limit(ip_address, limit=20, window=10):
    now = time.time()
    cutoff = now - window
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        _begin_tx(conn)
        cursor.execute(
            "INSERT INTO rate_tracker (ip_address, request_time) VALUES (%s, %s)",
            (ip_address, now),
        )
        cursor.execute("DELETE FROM rate_tracker WHERE request_time < %s", (cutoff,))
        cursor.execute(
            "SELECT COUNT(*) FROM rate_tracker WHERE ip_address = %s AND request_time >= %s",
            (ip_address, cutoff),
        )
        count = cursor.fetchone()[0]
        conn.commit()
        return count > limit
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


def get_blocked_ip_record(ip_address):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT id, ip_address, reason, threat_type, ai_analysis, blocked_at
            FROM blocked_ips
            WHERE ip_address = %s
            LIMIT 1
            """,
            (ip_address,),
        )
        row = cursor.fetchone()
        conn.commit()
        if not row:
            return None
        row["blocked_at"] = _fmt_ts(row["blocked_at"])
        row["threat_type"] = normalize_threat_category(row.get("threat_type") or row.get("reason"))
        return row
    finally:
        cursor.close()
        conn.close()


def is_ip_blocked(ip_address):
    return get_blocked_ip_record(ip_address) is not None


def block_ip(ip_address, reason, ai_analysis="Analyzing threat with Gemini AI...", threat_type="Manual Block"):
    clean_threat = normalize_threat_category(threat_type or reason)
    now_ts = server_now()
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            INSERT INTO blocked_ips (ip_address, reason, threat_type, ai_analysis, blocked_at)
            VALUES (%s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
                reason = VALUES(reason),
                threat_type = VALUES(threat_type),
                ai_analysis = VALUES(ai_analysis),
                blocked_at = VALUES(blocked_at)
            """,
            (ip_address, reason[:255], clean_threat[:100], ai_analysis, now_ts),
        )
        conn.commit()
        return {
            "ip_address": ip_address,
            "reason": reason[:255],
            "threat_type": clean_threat[:100],
            "ai_analysis": ai_analysis,
            "blocked_at": now_ts,
        }
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


def update_blocked_ip_analysis(ip_address, ai_analysis):
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "UPDATE blocked_ips SET ai_analysis = %s WHERE ip_address = %s",
            (ai_analysis, ip_address),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


def unblock_ip(ip_address):
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        _begin_tx(conn)
        cursor.execute("DELETE FROM blocked_ips WHERE ip_address = %s", (ip_address,))
        deleted = cursor.rowcount
        cursor.execute("DELETE FROM rate_tracker WHERE ip_address = %s", (ip_address,))
        conn.commit()
        return deleted > 0
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


def get_dashboard_stats():
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        stats = _fetch_stats(cursor)
        conn.commit()
        return stats
    finally:
        cursor.close()
        conn.close()


def _fetch_stats(cursor):
    cursor.execute("SELECT COUNT(*) FROM traffic_logs")
    total_requests = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM traffic_logs WHERE status = 'BLOCKED'")
    blocked_requests = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM blocked_ips")
    active_bans = cursor.fetchone()[0]

    cursor.execute(
        """
        SELECT threat_type, COUNT(*)
        FROM traffic_logs
        WHERE status = 'BLOCKED'
        GROUP BY threat_type
        """
    )
    breakdown_map = {}
    for raw_cat, cnt in cursor.fetchall():
        cat = normalize_threat_category(raw_cat)
        if cat in ("Blocked IP", "Normal Traffic"):
            continue
        breakdown_map[cat] = breakdown_map.get(cat, 0) + int(cnt)

    return {
        "total_requests": total_requests,
        "blocked_requests": blocked_requests,
        "allowed_requests": max(0, total_requests - blocked_requests),
        "active_bans": active_bans,
        "threat_breakdown": [
            {"name": k, "count": v} for k, v in sorted(breakdown_map.items(), key=lambda item: -item[1])
        ],
    }


def _fetch_recent_logs(cursor, limit=60):
    cursor.execute(
        """
        SELECT id, ip_address, endpoint, method, status, threat_type, timestamp
        FROM traffic_logs
        ORDER BY id DESC
        LIMIT %s
        """,
        (limit,),
    )
    rows = cursor.fetchall()
    for r in rows:
        r["timestamp"] = _fmt_ts(r["timestamp"])
        r["threat_type"] = normalize_threat_category(r["threat_type"])
    return rows


def _fetch_blocked_ips(cursor):
    cursor.execute(
        """
        SELECT id, ip_address, reason, threat_type, ai_analysis, blocked_at
        FROM blocked_ips
        ORDER BY id DESC
        """
    )
    rows = cursor.fetchall()
    for r in rows:
        r["blocked_at"] = _fmt_ts(r["blocked_at"])
        r["threat_type"] = normalize_threat_category(r.get("threat_type") or r.get("reason"))
    return rows


def _fetch_all_users_for_admin(cursor):
    cursor.execute(
        """
        SELECT id, full_name, email, phone, account_number, balance, account_status, role, created_at
        FROM users
        WHERE role = 'USER'
        ORDER BY id DESC
        """
    )
    users = cursor.fetchall()
    for u in users:
        u["balance"] = float(u["balance"])
        u["account_status"] = normalize_account_status(u["account_status"])
        u["created_at"] = _fmt_ts(u["created_at"])
    return users


def get_recent_logs(limit=60):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        rows = _fetch_recent_logs(cursor, limit)
        conn.commit()
        return rows
    finally:
        cursor.close()
        conn.close()


def get_blocked_ips():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        rows = _fetch_blocked_ips(cursor)
        conn.commit()
        return rows
    finally:
        cursor.close()
        conn.close()


def get_soc_snapshot(log_limit=60):
    conn = get_db_connection()
    dict_cursor = conn.cursor(dictionary=True)
    plain_cursor = conn.cursor()
    try:
        stats = _fetch_stats(plain_cursor)
        logs = _fetch_recent_logs(dict_cursor, log_limit)
        blocked_ips = _fetch_blocked_ips(dict_cursor)
        users = _fetch_all_users_for_admin(dict_cursor)
        conn.commit()  # Ensure clean snapshot read state on next poll
        return {
            "stats": stats,
            "logs": logs,
            "blocked_ips": blocked_ips,
            "users": users,
            "server_time": server_now(),
        }
    finally:
        plain_cursor.close()
        dict_cursor.close()
        conn.close()


# --- Auth & User Banking Functions ---

def _fetch_user_transactions(cursor, user_id):
    cursor.execute(
        """
        SELECT id, user_id, tx_type, amount, note, balance_after, created_at
        FROM user_transactions
        WHERE user_id = %s
        ORDER BY id DESC
        """,
        (user_id,),
    )
    txs = cursor.fetchall()
    for tx in txs:
        tx["amount"] = float(tx["amount"])
        tx["balance_after"] = float(tx["balance_after"])
        tx["created_at"] = _fmt_ts(tx["created_at"])
    return txs


def register_user(full_name, email, password, phone="", address=""):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        _begin_tx(conn)
        cursor.execute("SELECT id FROM users WHERE email = %s", (email,))
        if cursor.fetchone():
            conn.rollback()
            return {"success": False, "error": "An account with this email already exists."}

        acc_num = None
        for _ in range(15):
            candidate = f"SVB-2026-{random.randint(100000, 999999)}"
            cursor.execute("SELECT id FROM users WHERE account_number = %s", (candidate,))
            if not cursor.fetchone():
                acc_num = candidate
                break
        if not acc_num:
            acc_num = f"SVB-{int(time.time())}"

        starting_balance = 25000.00
        now_ts = server_now()

        cursor.execute(
            """
            INSERT INTO users (full_name, email, password_hash, phone, address, account_number, balance, account_status, role, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, 'ACTIVE', 'USER', %s)
            """,
            (full_name, email, hash_password(password), phone, address, acc_num, starting_balance, now_ts),
        )
        user_id = cursor.lastrowid
        cursor.execute(
            """
            INSERT INTO user_transactions (user_id, tx_type, amount, note, balance_after, created_at)
            VALUES (%s, 'DEPOSIT', %s, 'Welcome Opening Deposit', %s, %s)
            """,
            (user_id, starting_balance, starting_balance, now_ts),
        )
        conn.commit()
        return {"success": True, "user_id": user_id}
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


def login_user(email, password):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT id, full_name, email, phone, address, account_number, balance, account_status, role, created_at
            FROM users
            WHERE email = %s AND password_hash = %s
            """,
            (email, hash_password(password)),
        )
        user = cursor.fetchone()
        conn.commit()
        if not user:
            return None
        user["balance"] = float(user["balance"])
        user["account_status"] = normalize_account_status(user["account_status"])
        user["created_at"] = _fmt_ts(user["created_at"])
        return user
    finally:
        cursor.close()
        conn.close()


def get_user_profile_and_tx(user_id):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT id, full_name, email, phone, address, account_number, balance, account_status, role, created_at
            FROM users
            WHERE id = %s
            """,
            (user_id,),
        )
        user = cursor.fetchone()
        if not user:
            conn.commit()
            return None
        user["balance"] = float(user["balance"])
        user["account_status"] = normalize_account_status(user["account_status"])
        user["created_at"] = _fmt_ts(user["created_at"])

        txs = _fetch_user_transactions(cursor, user_id)
        conn.commit()

        return {
            "user": user,
            "balance": user["balance"],
            "account_status": user["account_status"],
            "transactions": txs,
            "server_time": server_now(),
        }
    finally:
        cursor.close()
        conn.close()


def process_user_transaction(user_id, tx_type, amount, note=""):
    tx_type = (tx_type or "").strip().upper()
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        _begin_tx(conn)

        # Lock user row inside explicit transaction for atomic balance updates
        cursor.execute(
            """
            SELECT id, full_name, email, phone, address, account_number, balance, account_status, role, created_at
            FROM users
            WHERE id = %s
            FOR UPDATE
            """,
            (user_id,),
        )
        user = cursor.fetchone()
        if not user:
            conn.rollback()
            return {"success": False, "error": "User account not found.", "http_status": 404}
        if user["role"] == "ADMIN":
            conn.rollback()
            return {
                "success": False,
                "error": "Admin accounts cannot perform personal deposits or withdrawals.",
                "http_status": 400,
            }

        account_status = normalize_account_status(user["account_status"])
        if account_status != "ACTIVE":
            conn.rollback()
            return {
                "success": False,
                "account_frozen": True,
                "account_status": account_status,
                "balance": float(user["balance"]),
                "error": "Account is frozen by SafeVault Admin. Deposits and withdrawals are disabled while your balance remains protected.",
                "http_status": 423,
            }

        current_balance = float(user["balance"])
        amount = round(float(amount), 2)
        if amount <= 0:
            conn.rollback()
            return {"success": False, "error": "Amount must be greater than ₹0.", "http_status": 400}

        if tx_type == "WITHDRAW":
            if amount > current_balance:
                conn.rollback()
                return {
                    "success": False,
                    "error": f"Insufficient account balance. Available: ₹{current_balance:,.2f}.",
                    "http_status": 400,
                }
            new_balance = round(current_balance - amount, 2)
        elif tx_type == "DEPOSIT":
            new_balance = round(current_balance + amount, 2)
        else:
            conn.rollback()
            return {"success": False, "error": "Invalid transaction type.", "http_status": 400}

        now_ts = server_now()
        clean_note = (note or "").strip() or f"{tx_type.title()} via SafeVault Web"

        cursor.execute("UPDATE users SET balance = %s WHERE id = %s", (new_balance, user_id))
        cursor.execute(
            """
            INSERT INTO user_transactions (user_id, tx_type, amount, note, balance_after, created_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (user_id, tx_type, amount, clean_note[:255], new_balance, now_ts),
        )
        tx_id = cursor.lastrowid
        conn.commit()

        # Re-read updated full transaction list (ORDER BY id DESC) right after commit
        txs = _fetch_user_transactions(cursor, user_id)
        conn.commit()

        user["balance"] = new_balance
        user["account_status"] = account_status
        user["created_at"] = _fmt_ts(user["created_at"])

        return {
            "success": True,
            "balance": new_balance,
            "status": account_status,
            "account_status": account_status,
            "user": user,
            "transactions": txs,
            "timestamp": now_ts,
            "transaction": {
                "id": tx_id,
                "user_id": user_id,
                "tx_type": tx_type,
                "amount": amount,
                "note": clean_note[:255],
                "balance_after": new_balance,
                "created_at": now_ts,
            },
        }
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


def search_user_transactions(user_id, query):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        like_pattern = f"%{query}%"
        cursor.execute(
            """
            SELECT id, user_id, tx_type, amount, note, balance_after, created_at
            FROM user_transactions
            WHERE user_id = %s AND (note LIKE %s OR tx_type LIKE %s)
            ORDER BY id DESC
            """,
            (user_id, like_pattern, like_pattern),
        )
        rows = cursor.fetchall()
        conn.commit()
        for r in rows:
            r["amount"] = float(r["amount"])
            r["balance_after"] = float(r["balance_after"])
            r["created_at"] = _fmt_ts(r["created_at"])
        return rows
    finally:
        cursor.close()
        conn.close()


# --- Admin Account Control Functions (Freeze / Activate without altering balance) ---

def get_all_users_for_admin():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        users = _fetch_all_users_for_admin(cursor)
        conn.commit()
        return users
    finally:
        cursor.close()
        conn.close()


def set_user_account_status(user_id, new_status):
    canonical_status = normalize_account_status(new_status)
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "UPDATE users SET account_status = %s WHERE id = %s AND role = 'USER'",
            (canonical_status, user_id),
        )
        updated = cursor.rowcount
        conn.commit()
        return canonical_status, updated > 0
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


if __name__ == "__main__":
    init_db()
