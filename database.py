"""
database.py — SQLite Database Layer
Creates and seeds the fraud detection database with realistic transaction data,
including fraud rings, circular flows, burst patterns, and fan-out laundering.
"""

import sqlite3
import random
import os
import hashlib
from datetime import datetime, timedelta

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fraud_detection.db")

# ── Schema ──────────────────────────────────────────────────────────────────

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id      TEXT UNIQUE NOT NULL,
    holder_name     TEXT NOT NULL,
    account_type    TEXT NOT NULL,          -- personal, business, shell
    created_date    TEXT NOT NULL,
    country         TEXT NOT NULL,
    risk_score      REAL DEFAULT 0.0,
    is_flagged      INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS transactions (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    txn_id          TEXT UNIQUE NOT NULL,
    from_account    TEXT NOT NULL,
    to_account      TEXT NOT NULL,
    amount          REAL NOT NULL,
    currency        TEXT DEFAULT 'USD',
    timestamp       TEXT NOT NULL,
    txn_type        TEXT NOT NULL,          -- transfer, payment, withdrawal
    status          TEXT DEFAULT 'completed',
    is_fraudulent   INTEGER DEFAULT 0,
    FOREIGN KEY (from_account) REFERENCES accounts(account_id),
    FOREIGN KEY (to_account)   REFERENCES accounts(account_id)
);

CREATE TABLE IF NOT EXISTS fraud_labels (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id      TEXT NOT NULL,
    label           TEXT NOT NULL,          -- fraud_ring, money_laundering, burst, clean
    confidence      REAL DEFAULT 1.0,
    detected_at     TEXT NOT NULL,
    FOREIGN KEY (account_id) REFERENCES accounts(account_id)
);

CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id        TEXT UNIQUE NOT NULL,
    account_id      TEXT NOT NULL,
    alert_type      TEXT NOT NULL,
    severity        TEXT NOT NULL,          -- critical, high, medium, low
    description     TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    is_resolved     INTEGER DEFAULT 0,
    FOREIGN KEY (account_id) REFERENCES accounts(account_id)
);

CREATE TABLE IF NOT EXISTS alert_subscribers (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    email           TEXT NOT NULL,
    min_severity    TEXT DEFAULT 'critical',
    is_active       INTEGER DEFAULT 1,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_reports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    txn_id          TEXT NOT NULL,
    reported_by     TEXT DEFAULT 'dashboard_user',
    reason          TEXT DEFAULT 'manual_flag',
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_txn_from ON transactions(from_account);
CREATE INDEX IF NOT EXISTS idx_txn_to   ON transactions(to_account);
CREATE INDEX IF NOT EXISTS idx_txn_time ON transactions(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_account ON alerts(account_id);
"""

# ── Helpers ─────────────────────────────────────────────────────────────────

FIRST_NAMES = [
    "James", "Maria", "Robert", "Linda", "Michael", "Sarah", "David", "Jennifer",
    "William", "Elizabeth", "Richard", "Patricia", "Joseph", "Barbara", "Thomas",
    "Susan", "Charles", "Jessica", "Daniel", "Karen", "Ahmed", "Yuki", "Wei",
    "Olga", "Carlos", "Fatima", "Hans", "Priya", "Ivan", "Amara", "Liam",
    "Emma", "Noah", "Olivia", "Ethan", "Ava", "Mason", "Sophia", "Lucas", "Mia"
]

LAST_NAMES = [
    "Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis",
    "Rodriguez", "Martinez", "Anderson", "Taylor", "Thomas", "Jackson", "White",
    "Harris", "Martin", "Thompson", "Moore", "Clark", "Müller", "Tanaka", "Chen",
    "Petrov", "Santos", "Al-Farsi", "Schmidt", "Sharma", "Volkov", "Okafor"
]

COUNTRIES = ["USA", "UK", "Germany", "Japan", "Brazil", "India", "Nigeria", "Russia", "Canada", "Australia",
             "France", "China", "UAE", "Singapore", "Switzerland"]

ACCOUNT_TYPES = ["personal", "business", "personal", "personal", "business"]  # weighted

TXN_TYPES = ["transfer", "payment", "withdrawal", "transfer", "transfer", "payment"]  # weighted


def _uid(prefix, i):
    h = hashlib.md5(f"{prefix}_{i}_{random.random()}".encode()).hexdigest()[:12]
    return f"{prefix}_{h}"


def _random_date(start, end):
    delta = end - start
    return start + timedelta(seconds=random.randint(0, int(delta.total_seconds())))


# ── Seeding ─────────────────────────────────────────────────────────────────

def seed_database(conn):
    """Populate with ~500 accounts and ~5000 transactions including fraud patterns."""
    cur = conn.cursor()

    # Check if already seeded
    cur.execute("SELECT COUNT(*) FROM accounts")
    if cur.fetchone()[0] > 0:
        return

    random.seed(42)  # Reproducible
    now = datetime(2026, 3, 26, 18, 0, 0)
    start_date = now - timedelta(days=365)

    # ── 1. Create Accounts ──────────────────────────────────────────────
    accounts = []
    for i in range(500):
        acc_id = _uid("ACC", i)
        name = f"{random.choice(FIRST_NAMES)} {random.choice(LAST_NAMES)}"
        acc_type = random.choice(ACCOUNT_TYPES)
        created = _random_date(start_date - timedelta(days=730), start_date)
        country = random.choice(COUNTRIES)
        accounts.append((acc_id, name, acc_type, created.isoformat(), country))

    cur.executemany(
        "INSERT INTO accounts (account_id, holder_name, account_type, created_date, country) VALUES (?,?,?,?,?)",
        accounts
    )
    acc_ids = [a[0] for a in accounts]

    # ── 2. Normal Transactions (~3500) ──────────────────────────────────
    normal_txns = []
    for i in range(3500):
        sender = random.choice(acc_ids)
        receiver = random.choice(acc_ids)
        while receiver == sender:
            receiver = random.choice(acc_ids)
        amount = round(random.lognormvariate(4.5, 1.5), 2)
        amount = min(amount, 50000)
        ts = _random_date(start_date, now)
        txn_type = random.choice(TXN_TYPES)
        txn_id = _uid("TXN", i)
        normal_txns.append((txn_id, sender, receiver, amount, "USD", ts.isoformat(), txn_type, "completed", 0))

    # ── 3. Fraud Pattern: Rings (circular flows) ───────────────────────
    fraud_txns = []
    fraud_accounts = set()
    ring_sizes = [4, 5, 6, 5, 4, 7, 3, 5, 6, 4]  # 10 fraud rings
    txn_counter = 4000

    for ring_idx, ring_size in enumerate(ring_sizes):
        ring_members = random.sample(acc_ids, ring_size)
        fraud_accounts.update(ring_members)
        base_amount = random.uniform(5000, 25000)
        ring_time = _random_date(now - timedelta(days=30), now)

        for j in range(ring_size):
            sender = ring_members[j]
            receiver = ring_members[(j + 1) % ring_size]
            amount = round(base_amount * random.uniform(0.95, 1.05), 2)
            ts = ring_time + timedelta(minutes=random.randint(1, 60))
            txn_id = _uid("TXN", txn_counter)
            txn_counter += 1
            fraud_txns.append((txn_id, sender, receiver, amount, "USD", ts.isoformat(), "transfer", "completed", 1))

    # ── 4. Fraud Pattern: Burst (rapid fire from single account) ───────
    for burst_idx in range(8):
        burst_account = random.choice(acc_ids)
        fraud_accounts.add(burst_account)
        burst_time = _random_date(now - timedelta(days=14), now)
        targets = random.sample(acc_ids, random.randint(10, 20))

        for t_idx, target in enumerate(targets):
            if target == burst_account:
                continue
            amount = round(random.uniform(500, 3000), 2)
            ts = burst_time + timedelta(seconds=random.randint(1, 300))
            txn_id = _uid("TXN", txn_counter)
            txn_counter += 1
            fraud_txns.append((txn_id, burst_account, target, amount, "USD", ts.isoformat(), "transfer", "completed", 1))

    # ── 5. Fraud Pattern: Fan-out Laundering (layered) ─────────────────
    for fan_idx in range(5):
        source = random.choice(acc_ids)
        fraud_accounts.add(source)
        layer1 = random.sample(acc_ids, 4)
        fan_time = _random_date(now - timedelta(days=20), now)

        for l1 in layer1:
            fraud_accounts.add(l1)
            amount = round(random.uniform(8000, 20000), 2)
            ts = fan_time + timedelta(minutes=random.randint(1, 30))
            txn_id = _uid("TXN", txn_counter)
            txn_counter += 1
            fraud_txns.append((txn_id, source, l1, amount, "USD", ts.isoformat(), "transfer", "completed", 1))

            # Layer 2
            layer2 = random.sample(acc_ids, 3)
            for l2 in layer2:
                fraud_accounts.add(l2)
                amount2 = round(amount / 3 * random.uniform(0.9, 1.1), 2)
                ts2 = ts + timedelta(minutes=random.randint(30, 120))
                txn_id = _uid("TXN", txn_counter)
                txn_counter += 1
                fraud_txns.append((txn_id, l1, l2, amount2, "USD", ts2.isoformat(), "transfer", "completed", 1))

    # ── Insert all transactions ─────────────────────────────────────────
    all_txns = normal_txns + fraud_txns
    cur.executemany(
        "INSERT INTO transactions (txn_id, from_account, to_account, amount, currency, timestamp, txn_type, status, is_fraudulent) VALUES (?,?,?,?,?,?,?,?,?)",
        all_txns
    )

    # ── 6. Fraud Labels ────────────────────────────────────────────────
    labels = []
    for acc_id in acc_ids:
        if acc_id in fraud_accounts:
            label_type = random.choice(["fraud_ring", "money_laundering", "burst_pattern"])
            confidence = round(random.uniform(0.75, 0.99), 2)
            labels.append((acc_id, label_type, confidence, now.isoformat()))
        else:
            labels.append((acc_id, "clean", 1.0, now.isoformat()))

    cur.executemany(
        "INSERT INTO fraud_labels (account_id, label, confidence, detected_at) VALUES (?,?,?,?)",
        labels
    )

    conn.commit()
    print(f"✓ Seeded {len(accounts)} accounts, {len(all_txns)} transactions ({len(fraud_txns)} fraudulent), "
          f"{len(fraud_accounts)} flagged accounts")


# ── Public API ──────────────────────────────────────────────────────────────

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    conn = get_connection()
    conn.executescript(SCHEMA)
    seed_database(conn)
    conn.close()


def get_stats():
    conn = get_connection()
    cur = conn.cursor()
    stats = {}
    cur.execute("SELECT COUNT(*) FROM accounts")
    stats["total_accounts"] = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM transactions")
    stats["total_transactions"] = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM transactions WHERE is_fraudulent = 1")
    stats["fraudulent_transactions"] = cur.fetchone()[0]
    cur.execute("SELECT COUNT(DISTINCT from_account) FROM transactions WHERE is_fraudulent = 1")
    stats["flagged_accounts"] = cur.fetchone()[0]
    cur.execute("SELECT SUM(amount) FROM transactions WHERE is_fraudulent = 1")
    stats["fraud_amount"] = round(cur.fetchone()[0] or 0, 2)
    cur.execute("SELECT SUM(amount) FROM transactions")
    stats["total_amount"] = round(cur.fetchone()[0] or 0, 2)
    cur.execute("SELECT COUNT(*) FROM alerts WHERE is_resolved = 0")
    stats["active_alerts"] = cur.fetchone()[0]
    stats["fraud_rate"] = round(stats["fraudulent_transactions"] / max(stats["total_transactions"], 1) * 100, 2)
    conn.close()
    return stats


def get_recent_transactions(limit=50):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT t.txn_id, t.from_account, t.to_account, t.amount, t.currency,
               t.timestamp, t.txn_type, t.status, t.is_fraudulent,
               a1.holder_name as sender_name, a2.holder_name as receiver_name
        FROM transactions t
        JOIN accounts a1 ON t.from_account = a1.account_id
        JOIN accounts a2 ON t.to_account = a2.account_id
        ORDER BY t.timestamp DESC
        LIMIT ?
    """, (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_all_transactions():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT from_account, to_account, amount, timestamp, is_fraudulent FROM transactions")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_accounts():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM accounts")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_alerts(limit=30):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT al.*, a.holder_name
        FROM alerts al
        JOIN accounts a ON al.account_id = a.account_id
        ORDER BY al.created_at DESC LIMIT ?
    """, (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def save_alerts(alert_list):
    conn = get_connection()
    cur = conn.cursor()
    for alert in alert_list:
        cur.execute("""
            INSERT OR IGNORE INTO alerts (alert_id, account_id, alert_type, severity, description, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (alert["alert_id"], alert["account_id"], alert["alert_type"],
              alert["severity"], alert["description"], alert["created_at"]))
    conn.commit()
    conn.close()


def update_risk_scores(scores_dict):
    """scores_dict: {account_id: risk_score}"""
    conn = get_connection()
    cur = conn.cursor()
    for acc_id, score in scores_dict.items():
        flagged = 1 if score >= 70 else 0
        cur.execute("UPDATE accounts SET risk_score = ?, is_flagged = ? WHERE account_id = ?",
                    (score, flagged, acc_id))
    conn.commit()
    conn.close()


def search_account(query):
    """Search for accounts by ID or name."""
    conn = get_connection()
    cur = conn.cursor()
    search = f"%{query}%"
    cur.execute("""
        SELECT a.*, 
               (SELECT COUNT(*) FROM transactions WHERE from_account = a.account_id) as sent_count,
               (SELECT COUNT(*) FROM transactions WHERE to_account = a.account_id) as recv_count,
               (SELECT COALESCE(SUM(amount),0) FROM transactions WHERE from_account = a.account_id) as total_sent,
               (SELECT COALESCE(SUM(amount),0) FROM transactions WHERE to_account = a.account_id) as total_received,
               (SELECT label FROM fraud_labels WHERE account_id = a.account_id LIMIT 1) as fraud_label
        FROM accounts a
        WHERE a.account_id LIKE ? OR a.holder_name LIKE ?
        LIMIT 20
    """, (search, search))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_account_transactions(account_id, limit=50):
    """Get all transactions for a specific account."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT t.txn_id, t.from_account, t.to_account, t.amount, t.currency,
               t.timestamp, t.txn_type, t.status, t.is_fraudulent,
               a1.holder_name as sender_name, a2.holder_name as receiver_name
        FROM transactions t
        JOIN accounts a1 ON t.from_account = a1.account_id
        JOIN accounts a2 ON t.to_account = a2.account_id
        WHERE t.from_account = ? OR t.to_account = ?
        ORDER BY t.timestamp DESC
        LIMIT ?
    """, (account_id, account_id, limit))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_filtered_transactions(limit=50, start_date=None, end_date=None):
    """Get transactions with optional date filtering."""
    conn = get_connection()
    cur = conn.cursor()
    query = """
        SELECT t.txn_id, t.from_account, t.to_account, t.amount, t.currency,
               t.timestamp, t.txn_type, t.status, t.is_fraudulent,
               a1.holder_name as sender_name, a2.holder_name as receiver_name
        FROM transactions t
        JOIN accounts a1 ON t.from_account = a1.account_id
        JOIN accounts a2 ON t.to_account = a2.account_id
    """
    params = []
    conditions = []
    if start_date:
        conditions.append("t.timestamp >= ?")
        params.append(start_date)
    if end_date:
        conditions.append("t.timestamp <= ?")
        params.append(end_date)
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY t.timestamp DESC LIMIT ?"
    params.append(limit)
    cur.execute(query, params)
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def report_transaction(txn_id, reason="manual_flag"):
    """Flag a transaction as suspicious (human-in-the-loop)."""
    conn = get_connection()
    cur = conn.cursor()
    now = datetime.now().isoformat()
    cur.execute("INSERT INTO user_reports (txn_id, reason, created_at) VALUES (?,?,?)",
                (txn_id, reason, now))
    cur.execute("UPDATE transactions SET is_fraudulent = 1 WHERE txn_id = ?", (txn_id,))
    # Also update the fraud label for involved accounts
    cur.execute("SELECT from_account, to_account FROM transactions WHERE txn_id = ?", (txn_id,))
    row = cur.fetchone()
    if row:
        for acc in [row["from_account"], row["to_account"]]:
            cur.execute("SELECT id FROM fraud_labels WHERE account_id = ? AND label != 'clean'", (acc,))
            if not cur.fetchone():
                cur.execute("INSERT INTO fraud_labels (account_id, label, confidence, detected_at) VALUES (?,?,?,?)",
                            (acc, "user_reported", 0.8, now))
    conn.commit()
    conn.close()
    return True


def add_subscriber(email, min_severity="critical"):
    """Add an email subscriber for fraud alerts."""
    conn = get_connection()
    cur = conn.cursor()
    now = datetime.now().isoformat()
    cur.execute("SELECT id FROM alert_subscribers WHERE email = ?", (email,))
    if cur.fetchone():
        cur.execute("UPDATE alert_subscribers SET min_severity = ?, is_active = 1 WHERE email = ?",
                    (min_severity, email))
    else:
        cur.execute("INSERT INTO alert_subscribers (email, min_severity, created_at) VALUES (?,?,?)",
                    (email, min_severity, now))
    conn.commit()
    conn.close()
    return True


def get_subscribers():
    """Get all active subscribers."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM alert_subscribers WHERE is_active = 1")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_connected_accounts(account_id):
    """Get all accounts directly connected to a given account."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT DISTINCT a.account_id, a.holder_name, a.risk_score, a.is_flagged,
               'outgoing' as direction, SUM(t.amount) as total_amount, COUNT(*) as txn_count
        FROM transactions t
        JOIN accounts a ON t.to_account = a.account_id
        WHERE t.from_account = ?
        GROUP BY a.account_id
        UNION
        SELECT DISTINCT a.account_id, a.holder_name, a.risk_score, a.is_flagged,
               'incoming' as direction, SUM(t.amount) as total_amount, COUNT(*) as txn_count
        FROM transactions t
        JOIN accounts a ON t.from_account = a.account_id
        WHERE t.to_account = ?
        GROUP BY a.account_id
    """, (account_id, account_id))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


if __name__ == "__main__":
    init_db()
    stats = get_stats()
    for k, v in stats.items():
        print(f"  {k}: {v}")
