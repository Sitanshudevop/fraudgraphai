"""
fraud_model.py — ML-Based Fraud Detection Model
Combines graph features with transaction features and uses an Isolation Forest
to detect anomalous accounts. Produces risk scores and performance metrics.
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import precision_score, recall_score, f1_score, accuracy_score, confusion_matrix
from sklearn.model_selection import cross_val_predict, StratifiedKFold
import hashlib
from datetime import datetime

from database import get_all_transactions, get_connection, update_risk_scores, save_alerts
from graph_engine import TransactionGraph


# Feature columns used by the model
FEATURE_COLS = [
    "in_degree", "out_degree", "total_degree", "degree_ratio",
    "total_out_amount", "total_in_amount", "net_flow",
    "avg_out_amount", "avg_in_amount", "out_count", "in_count",
    "pagerank", "betweenness", "clustering_coeff",
    "hub_score", "authority_score"
]


class FraudDetector:
    """Fraud detection system combining graph analysis with hybrid ML (Isolation Forest + Random Forest)."""

    def __init__(self):
        self.graph = TransactionGraph()
        self.model = None
        self.supervised_model = None
        self.scaler = StandardScaler()
        self.risk_scores = {}
        self.metrics = {}
        self._is_trained = False
        self._extra_features = {}  # anomaly scores, balances from real dataset

    def set_extra_features(self, anomaly_scores=None, balance_map=None):
        """Set extra features from the imported dataset for improved accuracy."""
        if anomaly_scores:
            for node, score in anomaly_scores.items():
                if node not in self._extra_features:
                    self._extra_features[node] = {}
                self._extra_features[node]["dataset_anomaly_score"] = score
        if balance_map:
            for node, balance in balance_map.items():
                if node not in self._extra_features:
                    self._extra_features[node] = {}
                self._extra_features[node]["account_balance"] = balance

    def build_graph(self):
        """Build transaction graph from database."""
        transactions = get_all_transactions()
        self.graph.build_from_transactions(transactions)
        return {
            "nodes": self.graph.num_nodes,
            "edges": self.graph.num_edges
        }

    def train(self, contamination=None):
        """Train hybrid model: Isolation Forest (unsupervised) + Random Forest (supervised)."""
        # Extract features for all nodes
        all_features = self.graph.extract_all_features()

        if len(all_features) == 0:
            return {"error": "No data to train on"}

        # Build feature matrix with graph features
        nodes = list(all_features.keys())
        X = pd.DataFrame([all_features[n] for n in nodes])[FEATURE_COLS]

        # Enrich with extra dataset features (anomaly scores, balances)
        if self._extra_features:
            X["dataset_anomaly_score"] = [self._extra_features.get(n, {}).get("dataset_anomaly_score", 0) for n in nodes]
            X["account_balance"] = [self._extra_features.get(n, {}).get("account_balance", 0) for n in nodes]

        X = X.fillna(0)

        # Get ground truth labels for supervised model
        conn = get_connection()
        cur = conn.cursor()
        y_true = []
        for node in nodes:
            cur.execute("SELECT label FROM fraud_labels WHERE account_id = ?", (node,))
            row = cur.fetchone()
            is_fraud = 0 if (row is None or row["label"] == "clean") else 1
            y_true.append(is_fraud)
        conn.close()
        y_true = np.array(y_true)

        # Auto-detect contamination
        fraud_count = int(y_true.sum())
        total_count = len(y_true)
        if contamination is None:
            if fraud_count > 0:
                contamination = max(0.01, min(0.5, fraud_count / total_count))
                print(f"  ✓ Auto-detected contamination: {contamination:.4f} ({fraud_count}/{total_count})")
            else:
                contamination = 0.05

        # Scale features
        X_scaled = self.scaler.fit_transform(X)

        # ── Model 1: Isolation Forest (unsupervised anomaly detection) ──
        self.model = IsolationForest(
            n_estimators=200,
            max_samples='auto',
            contamination=contamination,
            max_features=1.0,
            bootstrap=False,
            random_state=42,
            n_jobs=-1
        )
        self.model.fit(X_scaled)
        iso_raw = self.model.decision_function(X_scaled)
        iso_preds = self.model.predict(X_scaled)

        # ── Model 2: Random Forest (supervised, if labels available) ────
        has_labels = fraud_count >= 5 and (total_count - fraud_count) >= 5
        if has_labels:
            self.supervised_model = RandomForestClassifier(
                n_estimators=300,
                max_depth=10,
                min_samples_split=5,
                min_samples_leaf=2,
                class_weight='balanced',
                random_state=42,
                n_jobs=-1
            )
            # Use cross-validation predictions so metrics reflect generalization
            n_splits = min(5, fraud_count)
            if n_splits >= 2:
                cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
                rf_proba = cross_val_predict(self.supervised_model, X_scaled, y_true,
                                             cv=cv, method='predict_proba')[:, 1]
            else:
                rf_proba = np.zeros(len(nodes))

            # Train final model on all data for future predictions
            self.supervised_model.fit(X_scaled, y_true)

            # ── Hybrid score: 60% supervised + 40% unsupervised ─────────
            # Normalize isolation forest scores to 0-1
            iso_min, iso_max = iso_raw.min(), iso_raw.max()
            if iso_max - iso_min > 0:
                iso_norm = 1 - (iso_raw - iso_min) / (iso_max - iso_min)
            else:
                iso_norm = np.full(len(iso_raw), 0.5)

            hybrid_score = 0.6 * rf_proba + 0.4 * iso_norm
            risk_scores = hybrid_score * 100

            # Use a lower threshold for better recall (0.35 instead of 0.5)
            predictions_binary = (hybrid_score >= 0.35).astype(int)
            print(f"  ✓ Hybrid model trained (Random Forest + Isolation Forest)")
        else:
            # No labels — fall back to pure Isolation Forest
            iso_min, iso_max = iso_raw.min(), iso_raw.max()
            if iso_max - iso_min > 0:
                normalized = (iso_raw - iso_min) / (iso_max - iso_min)
                risk_scores = (1 - normalized) * 100
            else:
                risk_scores = np.full(len(iso_raw), 50)
            predictions_binary = np.array([1 if p == -1 else 0 for p in iso_preds])
            print(f"  ✓ Isolation Forest model trained (no sufficient labels for supervised)")

        self.risk_scores = {nodes[i]: round(float(risk_scores[i]), 2) for i in range(len(nodes))}

        # Save risk scores to database
        update_risk_scores(self.risk_scores)

        # Calculate metrics against ground truth
        self._compute_metrics_direct(y_true, predictions_binary)

        # Generate alerts
        self._generate_alerts(nodes, risk_scores)

        self._is_trained = True
        return {
            "trained": True,
            "nodes_analyzed": len(nodes),
            "high_risk_count": sum(1 for s in risk_scores if s >= 70),
            "medium_risk_count": sum(1 for s in risk_scores if 40 <= s < 70),
            "low_risk_count": sum(1 for s in risk_scores if s < 40),
            "metrics": self.metrics
        }

    def _compute_metrics_direct(self, y_true, y_pred):
        """Compute precision, recall, F1 from arrays directly."""
        if len(np.unique(y_true)) < 2:
            self.metrics = {"note": "Insufficient labeled data for evaluation"}
            return

        self.metrics = {
            "accuracy": round(float(accuracy_score(y_true, y_pred)) * 100, 2),
            "precision": round(float(precision_score(y_true, y_pred, zero_division=0)) * 100, 2),
            "recall": round(float(recall_score(y_true, y_pred, zero_division=0)) * 100, 2),
            "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)) * 100, 2),
            "true_positives": int(np.sum((y_pred == 1) & (y_true == 1))),
            "false_positives": int(np.sum((y_pred == 1) & (y_true == 0))),
            "true_negatives": int(np.sum((y_pred == 0) & (y_true == 0))),
            "false_negatives": int(np.sum((y_pred == 0) & (y_true == 1))),
            "total_fraud": int(np.sum(y_true)),
            "total_clean": int(np.sum(y_true == 0)),
            "total_predicted_fraud": int(np.sum(y_pred)),
        }

    def _generate_alerts(self, nodes, risk_scores):
        """Generate fraud alerts for high-risk accounts."""
        alerts = []
        now = datetime.now().isoformat()

        for i, node in enumerate(nodes):
            score = float(risk_scores[i])
            if score >= 85:
                severity = "critical"
                alert_type = "high_risk_anomaly"
                desc = f"Account {node} has critical risk score {score:.1f}. Immediate review recommended."
            elif score >= 70:
                severity = "high"
                alert_type = "elevated_risk"
                desc = f"Account {node} shows elevated risk score {score:.1f}. Unusual transaction patterns detected."
            elif score >= 55:
                severity = "medium"
                alert_type = "moderate_risk"
                desc = f"Account {node} flagged with moderate risk score {score:.1f}. Monitor closely."
            else:
                continue

            alert_id = hashlib.md5(f"{node}_{now}".encode()).hexdigest()[:16]
            alerts.append({
                "alert_id": f"ALR_{alert_id}",
                "account_id": node,
                "alert_type": alert_type,
                "severity": severity,
                "description": desc,
                "created_at": now
            })

        if alerts:
            save_alerts(alerts)

        return alerts

    def get_risk_scores(self):
        """Return all risk scores."""
        return self.risk_scores

    def get_metrics(self):
        """Return model performance metrics."""
        return self.metrics

    def get_graph_visualization_data(self):
        """Get graph data for D3.js visualization, enriched with risk scores."""
        viz_data = self.graph.get_graph_data_for_viz(max_nodes=150)

        # Enrich nodes with risk scores
        for node_data in viz_data["nodes"]:
            node_data["risk_score"] = self.risk_scores.get(node_data["id"], 0)

        return viz_data

    def get_suspicious_patterns(self):
        """Get detected suspicious patterns."""
        patterns = self.graph.get_suspicious_subgraphs()
        cycles = self.graph.detect_cycles(max_length=5)
        return {
            "patterns": patterns[:20],
            "cycles_found": len(cycles),
            "fan_out_patterns": sum(1 for p in patterns if p["type"] == "fan_out"),
            "cycle_patterns": sum(1 for p in patterns if p["type"] == "cycle"),
        }

    def scan_realtime(self):
        """Run a full scan: build graph → train model → generate alerts."""
        graph_info = self.build_graph()
        train_result = self.train()
        patterns = self.get_suspicious_patterns()

        return {
            "graph": graph_info,
            "training": train_result,
            "patterns": patterns,
            "timestamp": datetime.now().isoformat()
        }
