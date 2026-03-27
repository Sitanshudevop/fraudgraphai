"""
data_importer.py — Import Real Dataset from archive/Data
Loads all 10 CSV files, merges them into a unified transaction graph dataset,
and imports into the SQLite database for higher accuracy fraud detection.
"""

import pandas as pd
import os
import hashlib
from datetime import datetime

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "archive", "Data")


def load_all_csvs():
    """Load and merge all CSV files from the archive dataset."""
    print("📂 Loading dataset from archive/Data...")

    # ── Load all files ──────────────────────────────────────────
    txn_records = pd.read_csv(os.path.join(DATA_DIR, "Transaction Data", "transaction_records.csv"))
    txn_metadata = pd.read_csv(os.path.join(DATA_DIR, "Transaction Data", "transaction_metadata.csv"))
    customer_data = pd.read_csv(os.path.join(DATA_DIR, "Customer Profiles", "customer_data.csv"))
    account_activity = pd.read_csv(os.path.join(DATA_DIR, "Customer Profiles", "account_activity.csv"))
    fraud_indicators = pd.read_csv(os.path.join(DATA_DIR, "Fraudulent Patterns", "fraud_indicators.csv"))
    suspicious_activity = pd.read_csv(os.path.join(DATA_DIR, "Fraudulent Patterns", "suspicious_activity.csv"))
    amount_data = pd.read_csv(os.path.join(DATA_DIR, "Transaction Amounts", "amount_data.csv"))
    anomaly_scores = pd.read_csv(os.path.join(DATA_DIR, "Transaction Amounts", "anomaly_scores.csv"))
    merchant_data = pd.read_csv(os.path.join(DATA_DIR, "Merchant Information", "merchant_data.csv"))
    category_labels = pd.read_csv(os.path.join(DATA_DIR, "Merchant Information", "transaction_category_labels.csv"))

    print(f"  ✓ Loaded {len(txn_records)} transactions, {len(customer_data)} customers, {len(merchant_data)} merchants")

    # ── Merge transactions ──────────────────────────────────────
    # Core: transaction_records + metadata + fraud + amounts + anomaly + category
    transactions = txn_records.merge(txn_metadata, on="TransactionID", how="left")
    transactions = transactions.merge(fraud_indicators, on="TransactionID", how="left")
    transactions = transactions.merge(amount_data, on="TransactionID", how="left")
    transactions = transactions.merge(anomaly_scores, on="TransactionID", how="left")
    transactions = transactions.merge(category_labels, on="TransactionID", how="left")

    # ── Merge customer profiles ─────────────────────────────────
    customers = customer_data.merge(account_activity, on="CustomerID", how="left")
    customers = customers.merge(suspicious_activity, on="CustomerID", how="left")

    print(f"  ✓ Merged dataset: {len(transactions)} transactions with {transactions.columns.tolist()}")
    print(f"  ✓ Customer profiles: {len(customers)} with {customers.columns.tolist()}")
    print(f"  ✓ Fraud rate: {transactions['FraudIndicator'].mean()*100:.2f}%")

    return transactions, customers, merchant_data


def import_to_database(conn):
    """Import the real dataset into the SQLite database."""
    transactions, customers, merchants = load_all_csvs()
    cur = conn.cursor()

    # ── Clear existing data ─────────────────────────────────────
    cur.execute("DELETE FROM alerts")
    cur.execute("DELETE FROM fraud_labels")
    cur.execute("DELETE FROM transactions")
    cur.execute("DELETE FROM accounts")
    conn.commit()

    # ── Import customer accounts ────────────────────────────────
    account_rows = []
    for _, row in customers.iterrows():
        cust_id = f"CUST_{int(row['CustomerID'])}"
        name = str(row.get("Name", f"Customer {row['CustomerID']}"))
        acc_type = "personal"
        created = str(row.get("LastLogin", "2022-01-01"))
        country = str(row.get("Address", "USA"))
        account_rows.append((cust_id, name, acc_type, created, country))

    # ── Import merchant accounts ────────────────────────────────
    merchant_rows = []
    for _, row in merchants.iterrows():
        merch_id = f"MERCH_{int(row['MerchantID'])}"
        name = str(row.get("MerchantName", f"Merchant {row['MerchantID']}"))
        location = str(row.get("Location", "USA"))
        merchant_rows.append((merch_id, name, "business", "2022-01-01", location))

    all_accounts = account_rows + merchant_rows
    cur.executemany(
        "INSERT INTO accounts (account_id, holder_name, account_type, created_date, country) VALUES (?,?,?,?,?)",
        all_accounts
    )
    print(f"  ✓ Imported {len(all_accounts)} accounts ({len(account_rows)} customers + {len(merchant_rows)} merchants)")

    # ── Import transactions ─────────────────────────────────────
    txn_rows = []
    for _, row in transactions.iterrows():
        txn_id = f"TXN_{int(row['TransactionID'])}"
        from_account = f"CUST_{int(row['CustomerID'])}"
        to_account = f"MERCH_{int(row['MerchantID'])}"
        amount = float(row.get("TransactionAmount", row.get("Amount", 0)))
        timestamp = str(row.get("Timestamp", "2022-01-01"))
        is_fraud = int(row.get("FraudIndicator", 0))
        category = str(row.get("Category", "transfer"))
        txn_type = "payment" if category in ["Online", "POS"] else "transfer"

        txn_rows.append((txn_id, from_account, to_account, amount, "USD", timestamp, txn_type, "completed", is_fraud))

    cur.executemany(
        "INSERT INTO transactions (txn_id, from_account, to_account, amount, currency, timestamp, txn_type, status, is_fraudulent) VALUES (?,?,?,?,?,?,?,?,?)",
        txn_rows
    )
    print(f"  ✓ Imported {len(txn_rows)} transactions ({sum(1 for r in txn_rows if r[8]==1)} fraudulent)")

    # ── Import fraud labels ─────────────────────────────────────
    now = datetime.now().isoformat()
    label_rows = []

    # Customer-level labels from suspicious_activity
    for _, row in customers.iterrows():
        cust_id = f"CUST_{int(row['CustomerID'])}"
        is_suspicious = int(row.get("SuspiciousFlag", 0))
        label = "suspicious_customer" if is_suspicious else "clean"
        confidence = 0.9 if is_suspicious else 1.0
        label_rows.append((cust_id, label, confidence, now))

    # Merchant labels (based on fraud transactions they received)
    fraud_by_merchant = transactions.groupby("MerchantID")["FraudIndicator"].sum()
    for merch_id, fraud_count in fraud_by_merchant.items():
        mid = f"MERCH_{int(merch_id)}"
        if fraud_count > 0:
            label_rows.append((mid, "fraud_associated_merchant", min(fraud_count / 10, 0.99), now))
        else:
            label_rows.append((mid, "clean", 1.0, now))

    cur.executemany(
        "INSERT INTO fraud_labels (account_id, label, confidence, detected_at) VALUES (?,?,?,?)",
        label_rows
    )

    conn.commit()
    print(f"  ✓ Imported {len(label_rows)} fraud labels")

    # ── Return anomaly scores for model enrichment ──────────────
    anomaly_map = {}
    for _, row in transactions.iterrows():
        cust_id = f"CUST_{int(row['CustomerID'])}"
        score = float(row.get("AnomalyScore", 0))
        if cust_id not in anomaly_map:
            anomaly_map[cust_id] = []
        anomaly_map[cust_id].append(score)

    # Average anomaly score per customer
    avg_anomaly = {k: sum(v) / len(v) for k, v in anomaly_map.items()}

    # Account balance map
    balance_map = {}
    for _, row in customers.iterrows():
        cust_id = f"CUST_{int(row['CustomerID'])}"
        balance_map[cust_id] = float(row.get("AccountBalance", 0))

    print("  ✓ Dataset import complete!")
    return avg_anomaly, balance_map


if __name__ == "__main__":
    import database
    database.init_db()
    conn = database.get_connection()
    import_to_database(conn)
    conn.close()
    stats = database.get_stats()
    print("\n📊 Database Stats:")
    for k, v in stats.items():
        print(f"  {k}: {v}")
