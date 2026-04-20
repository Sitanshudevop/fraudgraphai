"""
app.py — Flask API Server
Serves the fraud detection dashboard and provides REST API endpoints
for real-time fraud scanning, graph data, alerts, and model metrics.
"""

from flask import Flask, jsonify, render_template, request
from database import (init_db, get_stats, get_recent_transactions, get_alerts, get_connection,
                      search_account, get_account_transactions, get_filtered_transactions,
                      report_transaction, add_subscriber, get_subscribers, get_connected_accounts)
from fraud_model import FraudDetector
from data_importer import import_to_database
from datetime import datetime
import os, csv, io, hashlib
import dataset_cache

app = Flask(__name__)
detector = FraudDetector()
EXTERNAL_DATASETS = dataset_cache.load_datasets()


# ── Feature 11: Explainable AI Chatbot ─────────────────────────────────────

@app.route("/api/xai-chat", methods=["POST"])
def api_xai_chat():
    """Provides plain-english explanations for fraud verdicts."""
    data = request.get_json()
    query = data.get("query", "").strip()

    if not query:
        return jsonify({"success": False, "error": "Query cannot be empty."})

    original_query = query
    is_url = False
    if "://" in query or query.startswith("www.") or ("." in query and " " not in query):
        is_url = True
        from urllib.parse import urlparse
        if not query.startswith("http"):
            query = "https://" + query
        parsed = urlparse(query)
        query = parsed.netloc or query

    if is_url:
        if original_query in EXTERNAL_DATASETS.get('phishing_urls', set()) or query in EXTERNAL_DATASETS.get('phishing_urls', set()):
            reply = f"🚨 **Verdict: DANGEROUS**<br><br>The website <b>{original_query}</b> was instantly flagged by the AI. It appears in our external threat intelligence database as a known phishing or scam domain. Please completely avoid interacting with this site."
        elif original_query in EXTERNAL_DATASETS.get('legit_urls', set()) or query in EXTERNAL_DATASETS.get('legit_urls', set()):
            reply = f"✅ **Verdict: SAFE**<br><br>The website <b>{original_query}</b> is verified. It matches records in our legitimate domains database and has no history of phishing or related scam activities."
        else:
            reply = f"⚠️ **Verdict: UNVERIFIED**<br><br>The website <b>{original_query}</b> is not present in any of our exact-match threat databases or legitimate lists. Exercise standard caution when visiting unrecognized domains."
        
        return jsonify({"success": True, "data": {"reply": reply}})

    # It's an Account ID or Name
    if query in EXTERNAL_DATASETS.get('fraud_accounts', set()):
        reply = f"🚨 **Verdict: DANGEROUS**<br><br>Account <b>{query}</b> is highly malicious. It was found directly inside the historical Payment Fraud data logs, indicating past involvement in fraudulent transfers or cash-out scams. We strongly advise blocking all transactions to this entity."
        return jsonify({"success": True, "data": {"reply": reply}})

    results = search_account(query)
    if not results:
        reply = f"⚠️ **Verdict: UNKNOWN**<br><br>I couldn't find any historical data for Account <b>{query}</b> in our network graph or threat datasets. New accounts have no trust established, so consider them potentially risky."
        return jsonify({"success": True, "data": {"reply": reply}})

    acc = results[0]
    acc_id = acc["account_id"]
    risk = detector.risk_scores.get(acc_id, acc.get("risk_score", 0))
    conns = get_connected_accounts(acc_id)
    flagged_conns = sum(1 for c in conns if c.get("is_flagged", 0))

    verdict = "DANGEROUS 🚨" if risk >= 70 else "SUSPICIOUS ⚠️" if risk >= 40 else "SAFE ✅"
    
    reasons = []
    if risk >= 70:
        reasons.append(f"its structural behavior in the transaction network perfectly matches known fraud patterns (Risk Score: {risk:.0f}/100).")
    elif risk >= 40:
        reasons.append(f"it shows moderate structural anomalies (Risk Score: {risk:.0f}/100) typical of money-mules.")
    else:
        reasons.append(f"it exhibits normal structural transaction patterns (Risk Score: {risk:.0f}/100) with a low probability of being a fraudster.")

    if flagged_conns > 0:
        reasons.append(f"Furthermore, this account has direct connections to <b>{flagged_conns} highly flagged/fraudulent accounts</b> in the network graph.")
    else:
        reasons.append("The account does not share direct links with any known flagged entities.")

    reply = f"**Verdict: {verdict}**<br><br>The AI analyzed Account <b>{acc_id}</b> and determined it is {verdict.split(' ')[0].lower()} because {' '.join(reasons)}"
    
    return jsonify({"success": True, "data": {"reply": reply}})


# ── Initialization ──────────────────────────────────────────────────────────

def initialize():
    """Initialize database, import real dataset, and run fraud scan."""
    print("⚡ Initializing Fraud Detection System...")
    init_db()
    print("✓ Database schema ready")

    # Import real dataset from archive
    data_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "archive", "Data")
    if os.path.exists(data_dir):
        print("📂 Real dataset found — importing archive data...")
        conn = get_connection()
        anomaly_scores, balance_map = import_to_database(conn)
        conn.close()
        # Feed extra features to the model
        detector.set_extra_features(anomaly_scores=anomaly_scores, balance_map=balance_map)
        print("✓ Real dataset imported with anomaly scores & balances")
    else:
        print("⚠ No archive dataset found — using synthetic data")

    print("⚡ Running initial fraud scan...")
    result = detector.scan_realtime()
    print(f"✓ Scan complete: {result['graph']['nodes']} nodes, {result['graph']['edges']} edges")
    metrics = result['training'].get('metrics', {})
    print(f"✓ Model metrics: Accuracy={metrics.get('accuracy', 'N/A')}%, Precision={metrics.get('precision', 'N/A')}%, "
          f"Recall={metrics.get('recall', 'N/A')}%, F1={metrics.get('f1_score', 'N/A')}%")
    print("═" * 60)
    print("  🛡️  Real-Time Graph-Based Fraud Detection System")
    print("  📊 Dashboard: http://127.0.0.1:5000")
    print("═" * 60)


# ── Page Routes ─────────────────────────────────────────────────────────────

@app.route("/")
def index():
    """Serve the main dashboard."""
    return render_template("index.html")


# ── Core API Routes ─────────────────────────────────────────────────────────

@app.route("/api/stats")
def api_stats():
    stats = get_stats()
    return jsonify({"success": True, "data": stats})


@app.route("/api/transactions")
def api_transactions():
    limit = request.args.get("limit", 50, type=int)
    start_date = request.args.get("start_date")
    end_date = request.args.get("end_date")
    if start_date or end_date:
        txns = get_filtered_transactions(limit, start_date, end_date)
    else:
        txns = get_recent_transactions(limit)
    for txn in txns:
        txn["sender_risk"] = detector.risk_scores.get(txn["from_account"], 0)
        txn["receiver_risk"] = detector.risk_scores.get(txn["to_account"], 0)
    return jsonify({"success": True, "data": txns})


@app.route("/api/graph")
def api_graph():
    viz_data = detector.get_graph_visualization_data()
    return jsonify({"success": True, "data": viz_data})


@app.route("/api/alerts")
def api_alerts():
    limit = request.args.get("limit", 30, type=int)
    alerts = get_alerts(limit)
    return jsonify({"success": True, "data": alerts})


@app.route("/api/metrics")
def api_metrics():
    metrics = detector.get_metrics()
    patterns = detector.get_suspicious_patterns()
    return jsonify({
        "success": True,
        "data": {
            "model_metrics": metrics,
            "patterns": patterns,
            "graph_info": {
                "nodes": detector.graph.num_nodes,
                "edges": detector.graph.num_edges
            }
        }
    })


@app.route("/api/scan", methods=["POST"])
def api_scan():
    result = detector.scan_realtime()
    return jsonify({"success": True, "data": result})


@app.route("/api/risk-distribution")
def api_risk_distribution():
    scores = detector.get_risk_scores()
    buckets = {"0-20": 0, "20-40": 0, "40-60": 0, "60-80": 0, "80-100": 0}
    for s in scores.values():
        if s < 20: buckets["0-20"] += 1
        elif s < 40: buckets["20-40"] += 1
        elif s < 60: buckets["40-60"] += 1
        elif s < 80: buckets["60-80"] += 1
        else: buckets["80-100"] += 1
    return jsonify({"success": True, "data": buckets})


# ── Feature 1: Account Search ──────────────────────────────────────────────

@app.route("/api/search")
def api_search():
    """Search for accounts by ID or name."""
    query = request.args.get("q", "")
    if len(query) < 2:
        return jsonify({"success": False, "error": "Query too short"})
    results = search_account(query)
    for r in results:
        r["risk_score"] = detector.risk_scores.get(r["account_id"], r.get("risk_score", 0))
    return jsonify({"success": True, "data": results})


@app.route("/api/account/<account_id>")
def api_account_detail(account_id):
    """Get full account details, transactions, and connected accounts."""
    results = search_account(account_id)
    if not results:
        return jsonify({"success": False, "error": "Account not found"})
    account = results[0]
    account["risk_score"] = detector.risk_scores.get(account_id, account.get("risk_score", 0))
    txns = get_account_transactions(account_id, 20)
    connected = get_connected_accounts(account_id)
    for c in connected:
        c["risk_score"] = detector.risk_scores.get(c["account_id"], c.get("risk_score", 0))
    return jsonify({
        "success": True,
        "data": {"account": account, "transactions": txns, "connected_accounts": connected}
    })


# ── Feature 2: CSV Upload ──────────────────────────────────────────────────

@app.route("/api/upload", methods=["POST"])
def api_upload():
    """Upload a CSV file with transaction data and re-analyze."""
    if 'file' not in request.files:
        return jsonify({"success": False, "error": "No file provided"})
    file = request.files['file']
    if not file.filename.endswith('.csv'):
        return jsonify({"success": False, "error": "Only CSV files are supported"})

    content = file.read().decode('utf-8')
    reader = csv.DictReader(io.StringIO(content))
    conn = get_connection()
    cur = conn.cursor()

    imported = 0
    for row in reader:
        txn_id = row.get('TransactionID', row.get('txn_id', f'UP_{imported}'))
        from_acc = row.get('from_account', row.get('CustomerID', row.get('sender', '')))
        to_acc = row.get('to_account', row.get('MerchantID', row.get('receiver', '')))
        amount = float(row.get('amount', row.get('Amount', row.get('TransactionAmount', 0))))
        timestamp = row.get('timestamp', row.get('Timestamp', datetime.now().isoformat()))
        is_fraud = int(row.get('is_fraudulent', row.get('FraudIndicator', 0)))

        if from_acc and to_acc:
            uid = f"UP_{hashlib.md5(str(txn_id).encode()).hexdigest()[:10]}"
            # Ensure accounts exist
            for acc in [str(from_acc), str(to_acc)]:
                cur.execute("INSERT OR IGNORE INTO accounts (account_id, holder_name, account_type, created_date, country) VALUES (?,?,?,?,?)",
                            (acc, f"Uploaded_{acc}", "personal", timestamp, "Unknown"))
            cur.execute("""INSERT OR IGNORE INTO transactions
                          (txn_id, from_account, to_account, amount, currency, timestamp, txn_type, status, is_fraudulent)
                          VALUES (?,?,?,?,?,?,?,?,?)""",
                        (uid, str(from_acc), str(to_acc), amount, "USD", timestamp, "transfer", "completed", is_fraud))
            imported += 1

    conn.commit()
    conn.close()

    # Re-analyze with new data
    result = detector.scan_realtime()
    return jsonify({
        "success": True,
        "data": {"imported": imported, "scan_result": result}
    })


# ── Feature 3: Report Suspicious ───────────────────────────────────────────

@app.route("/api/report", methods=["POST"])
def api_report():
    """Flag a transaction as suspicious (human-in-the-loop)."""
    data = request.get_json()
    txn_id = data.get("txn_id")
    reason = data.get("reason", "manual_flag")
    if not txn_id:
        return jsonify({"success": False, "error": "Missing txn_id"})
    report_transaction(txn_id, reason)
    return jsonify({"success": True, "message": f"Transaction {txn_id} flagged as suspicious"})


# ── Feature 6: Simulate Transaction ────────────────────────────────────────

@app.route("/api/simulate", methods=["POST"])
def api_simulate():
    """Simulate a transaction and predict fraud probability."""
    data = request.get_json()
    sender = data.get("sender", "")
    receiver = data.get("receiver", "")
    amount = float(data.get("amount", 0))

    if not sender or not receiver or amount <= 0:
        return jsonify({"success": False, "error": "Provide sender, receiver, and amount"})

    # Get risk scores for both parties
    sender_risk = detector.risk_scores.get(sender, 0)
    receiver_risk = detector.risk_scores.get(receiver, 0)

    # Override risk if they exist in external datasets
    if sender in EXTERNAL_DATASETS.get('fraud_accounts', set()):
        sender_risk = 99
    if receiver in EXTERNAL_DATASETS.get('fraud_accounts', set()):
        receiver_risk = 99

    # Check connected accounts
    sender_connections = get_connected_accounts(sender)
    receiver_connections = get_connected_accounts(receiver)

    # Check if they are already connected
    is_connected = any(c["account_id"] == receiver for c in sender_connections)

    # Compute fraud probability based on multiple factors
    risk_factors = []
    fraud_prob = 0

    # Factor 1: Sender risk
    if sender_risk >= 70:
        fraud_prob += 30
        risk_factors.append(f"Sender has high risk score ({sender_risk:.0f})")
    elif sender_risk >= 40:
        fraud_prob += 15
        risk_factors.append(f"Sender has moderate risk score ({sender_risk:.0f})")

    # Factor 2: Receiver risk
    if receiver_risk >= 70:
        fraud_prob += 30
        risk_factors.append(f"Receiver has high risk score ({receiver_risk:.0f})")
    elif receiver_risk >= 40:
        fraud_prob += 15
        risk_factors.append(f"Receiver has moderate risk score ({receiver_risk:.0f})")

    # Factor 3: Amount anomaly
    if amount > 10000:
        fraud_prob += 15
        risk_factors.append(f"Large transaction amount (${amount:,.2f})")
    elif amount > 5000:
        fraud_prob += 8
        risk_factors.append(f"Elevated transaction amount (${amount:,.2f})")

    # Factor 4: No prior relationship
    if not is_connected:
        fraud_prob += 10
        risk_factors.append("No prior transaction history between accounts")

    # Factor 5: Receiver has many connections to flagged accounts
    flagged_connections = sum(1 for c in receiver_connections if c.get("is_flagged", 0))
    if flagged_connections >= 3:
        fraud_prob += 15
        risk_factors.append(f"Receiver connected to {flagged_connections} flagged accounts")

    fraud_prob = min(fraud_prob, 99)

    if not risk_factors:
        risk_factors.append("No significant risk factors detected")

    verdict = "HIGH RISK" if fraud_prob >= 60 else "MODERATE RISK" if fraud_prob >= 30 else "LOW RISK"

    return jsonify({
        "success": True,
        "data": {
            "fraud_probability": fraud_prob,
            "verdict": verdict,
            "sender_risk": sender_risk,
            "receiver_risk": receiver_risk,
            "risk_factors": risk_factors,
            "is_connected": is_connected
        }
    })


# ── Feature 5: Connected Account Lookup ────────────────────────────────────

@app.route("/api/connected/<account_id>")
def api_connected(account_id):
    """Get all accounts connected to a given account."""
    connected = get_connected_accounts(account_id)
    for c in connected:
        c["risk_score"] = detector.risk_scores.get(c["account_id"], c.get("risk_score", 0))
    return jsonify({"success": True, "data": connected})


# ── Feature 8: Email Alert Subscription ────────────────────────────────────

@app.route("/api/subscribe", methods=["POST"])
def api_subscribe():
    """Subscribe email for fraud alerts."""
    data = request.get_json()
    email = data.get("email", "")
    severity = data.get("min_severity", "critical")
    if not email or "@" not in email:
        return jsonify({"success": False, "error": "Valid email required"})
    add_subscriber(email, severity)
    return jsonify({"success": True, "message": f"Subscribed {email} for {severity}+ alerts"})


@app.route("/api/subscribers")
def api_subscribers():
    subs = get_subscribers()
    return jsonify({"success": True, "data": subs})


# ── Feature 9: Safe Pay Check ──────────────────────────────────────────────

@app.route("/api/check-receiver", methods=["POST"])
def api_check_receiver():
    """Check if a receiver ID or URL is safe to pay."""
    data = request.get_json()
    receiver = data.get("receiver", "").strip()
    
    if not receiver:
        return jsonify({"success": False, "error": "Please provide a receiver ID or link"})
        
    # Basic URL extraction
    original_receiver = receiver
    is_url = False
    if "://" in receiver or receiver.startswith("www.") or ("." in receiver and " " not in receiver):
        is_url = True
        from urllib.parse import urlparse
        if not receiver.startswith("http"):
            receiver = "https://" + receiver
        parsed = urlparse(receiver)
        receiver = parsed.netloc or receiver

    # Check external datasets cache first
    if is_url:
        if original_receiver in EXTERNAL_DATASETS.get('phishing_urls', set()) or receiver in EXTERNAL_DATASETS.get('phishing_urls', set()):
            return jsonify({
                "success": True,
                "data": {
                    "receiver": receiver,
                    "status": "DANGEROUS",
                    "risk_score": 99,
                    "message": "Link matched against known phishing databases!"
                }
            })
        elif original_receiver in EXTERNAL_DATASETS.get('legit_urls', set()) or receiver in EXTERNAL_DATASETS.get('legit_urls', set()):
            return jsonify({
                "success": True,
                "data": {
                    "receiver": receiver,
                    "status": "SAFE",
                    "risk_score": 0,
                    "message": "Domain matched against known legit databases."
                }
            })
    else:
        if receiver in EXTERNAL_DATASETS.get('fraud_accounts', set()):
            return jsonify({
                "success": True,
                "data": {
                    "receiver": receiver,
                    "status": "DANGEROUS",
                    "risk_score": 99,
                    "message": "Known Fraudulent Account in Payment Fraud dataset."
                }
            })

    # Search for exactly this account or name
    results = search_account(receiver)
    
    risk_score = 0
    is_known = False
    
    if results:
        is_known = True
        acc = results[0]
        receiver_id = acc["account_id"]
        risk_score = detector.risk_scores.get(receiver_id, acc.get("risk_score", 0))
    else:
        if receiver in detector.risk_scores:
            is_known = True
            risk_score = detector.risk_scores[receiver]
            
    if not is_known:
        return jsonify({
            "success": True,
            "data": {
                "receiver": receiver,
                "status": "UNVERIFIED",
                "risk_score": 50,
                "message": "Unverified entity. No history found. Proceed with caution."
            }
        })
        
    if risk_score >= 60:
        return jsonify({
            "success": True,
            "data": {
                "receiver": receiver,
                "status": "DANGEROUS",
                "risk_score": risk_score,
                "message": f"High risk detected (Score: {risk_score:.0f}). Known suspicious entity."
            }
        })
    elif risk_score >= 30:
        return jsonify({
            "success": True,
            "data": {
                "receiver": receiver,
                "status": "WARNING",
                "risk_score": risk_score,
                "message": f"Moderate risk (Score: {risk_score:.0f}). Exercise caution."
            }
        })
    else:
        return jsonify({
            "success": True,
            "data": {
                "receiver": receiver,
                "status": "SAFE",
                "risk_score": risk_score,
                "message": "Verified. Low risk entity."
            }
        })



# ── Feature 12: Report Fraud ───────────────────────────────────────────────

@app.route("/api/report-fraud", methods=["POST"])
def api_report_fraud():
    """Allows users to manually flag a URL or Account ID as fraudulent."""
    data = request.get_json()
    entity = data.get("entity", "").strip()

    if not entity:
        return jsonify({"success": False, "error": "Entity cannot be empty."})

    is_url = False
    if "://" in entity or entity.startswith("www.") or ("." in entity and " " not in entity):
        is_url = True
        from urllib.parse import urlparse
        original_entity = entity
        if not entity.startswith("http"):
            entity = "https://" + entity
        parsed = urlparse(entity)
        entity = parsed.netloc or entity

    try:
        import os
        if is_url:
            EXTERNAL_DATASETS.setdefault('phishing_urls', set()).add(entity)
            with open("archive/Data/user_reported_fraud.txt", "a", encoding="utf-8") as f:
                f.write(f"URL,{entity}\n")
            return jsonify({"success": True, "data": {"message": f"URL {entity} added to threat intelligence."}})
        else:
            EXTERNAL_DATASETS.setdefault('fraud_accounts', set()).add(entity)
            with open("archive/Data/user_reported_fraud.txt", "a", encoding="utf-8") as f:
                f.write(f"ACCOUNT,{entity}\n")
            return jsonify({"success": True, "data": {"message": f"Account {entity} flagged as malicious."}})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)})


import time

def startup_routine():
    # If DB doesn't exist, one worker creates it, others wait. Then all load the graph.
    if not os.path.exists("fraud_detection.db"):
        try:
            # Atomic lock file creation to prevent race conditions
            os.close(os.open("db.lock", os.O_CREAT | os.O_EXCL | os.O_WRONLY))
            initialize()  # Creates DB and loads graph
        except FileExistsError:
            print("Database is being initialized by another worker. Waiting...")
            while not os.path.exists("fraud_detection.db") or os.path.getsize("fraud_detection.db") < 5000:
                time.sleep(1)
            print("Database ready. Loading graph into memory...")
            detector.scan_realtime()
        except Exception as e:
            print("Startup error:", e)
    else:
        # DB exists, just load graph into the current worker's memory
        if not detector._is_trained:
            print("Loading existing database into memory...")
            detector.scan_realtime()

startup_routine()

if __name__ == "__main__":
    app.run(debug=False, host="0.0.0.0", port=5000)

