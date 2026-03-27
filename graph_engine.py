"""
graph_engine.py — Graph-Based Feature Extraction Engine
Builds a directed transaction graph using NetworkX and extracts per-node
features for fraud detection: centrality, PageRank, community detection, cycle analysis.
"""

import networkx as nx
import numpy as np
from collections import defaultdict
from datetime import datetime

try:
    import community as community_louvain
    HAS_LOUVAIN = True
except ImportError:
    HAS_LOUVAIN = False


class TransactionGraph:
    """Builds and analyzes a directed transaction graph."""

    def __init__(self):
        self.G = nx.DiGraph()
        self.undirected_G = None
        self._features_cache = {}
        self._communities = {}

    def build_from_transactions(self, transactions):
        """
        Build graph from transaction records.
        transactions: list of dicts with from_account, to_account, amount, timestamp, is_fraudulent
        """
        self.G.clear()
        self._features_cache.clear()

        edge_data = defaultdict(lambda: {"weight": 0, "count": 0, "amounts": [], "fraud_count": 0})

        for txn in transactions:
            key = (txn["from_account"], txn["to_account"])
            edge_data[key]["weight"] += txn["amount"]
            edge_data[key]["count"] += 1
            edge_data[key]["amounts"].append(txn["amount"])
            edge_data[key]["fraud_count"] += txn.get("is_fraudulent", 0)

        # Add nodes with transaction aggregates
        node_stats = defaultdict(lambda: {
            "out_amount": 0, "in_amount": 0, "out_count": 0, "in_count": 0,
            "out_fraud": 0, "in_fraud": 0, "timestamps": []
        })

        for txn in transactions:
            node_stats[txn["from_account"]]["out_amount"] += txn["amount"]
            node_stats[txn["from_account"]]["out_count"] += 1
            node_stats[txn["from_account"]]["out_fraud"] += txn.get("is_fraudulent", 0)
            node_stats[txn["from_account"]]["timestamps"].append(txn.get("timestamp", ""))

            node_stats[txn["to_account"]]["in_amount"] += txn["amount"]
            node_stats[txn["to_account"]]["in_count"] += 1
            node_stats[txn["to_account"]]["in_fraud"] += txn.get("is_fraudulent", 0)

        for node, stats in node_stats.items():
            self.G.add_node(node, **stats)

        for (u, v), data in edge_data.items():
            self.G.add_edge(u, v,
                            weight=data["weight"],
                            count=data["count"],
                            avg_amount=np.mean(data["amounts"]),
                            fraud_count=data["fraud_count"])

        # Create undirected version for community detection
        self.undirected_G = self.G.to_undirected()
        self._detect_communities()

        return self

    def _detect_communities(self):
        """Detect communities using Louvain method or fallback."""
        if HAS_LOUVAIN and len(self.undirected_G.nodes()) > 0:
            try:
                self._communities = community_louvain.best_partition(self.undirected_G)
            except Exception:
                self._communities = {n: 0 for n in self.G.nodes()}
        else:
            # Fallback: connected components as communities
            self._communities = {}
            for i, comp in enumerate(nx.weakly_connected_components(self.G)):
                for node in comp:
                    self._communities[node] = i

    def extract_features(self, node):
        """Extract graph-based features for a single node."""
        if node in self._features_cache:
            return self._features_cache[node]

        if node not in self.G:
            return self._default_features()

        features = {}

        # Degree features
        features["in_degree"] = self.G.in_degree(node)
        features["out_degree"] = self.G.out_degree(node)
        features["total_degree"] = features["in_degree"] + features["out_degree"]
        features["degree_ratio"] = (features["out_degree"] / max(features["in_degree"], 1))

        # Amount features
        node_data = self.G.nodes[node]
        features["total_out_amount"] = node_data.get("out_amount", 0)
        features["total_in_amount"] = node_data.get("in_amount", 0)
        features["net_flow"] = features["total_out_amount"] - features["total_in_amount"]
        features["avg_out_amount"] = features["total_out_amount"] / max(features["out_degree"], 1)
        features["avg_in_amount"] = features["total_in_amount"] / max(features["in_degree"], 1)

        # Transaction count
        features["out_count"] = node_data.get("out_count", 0)
        features["in_count"] = node_data.get("in_count", 0)

        # Community
        features["community_id"] = self._communities.get(node, -1)

        self._features_cache[node] = features
        return features

    def extract_all_features(self):
        """Extract features for all nodes. Returns dict {node_id: feature_dict}."""
        # Compute expensive centrality metrics once for all nodes
        try:
            pagerank = nx.pagerank(self.G, max_iter=100, tol=1e-4)
        except Exception:
            pagerank = {n: 0 for n in self.G.nodes()}

        try:
            betweenness = nx.betweenness_centrality(self.G, k=min(100, len(self.G.nodes())))
        except Exception:
            betweenness = {n: 0 for n in self.G.nodes()}

        try:
            clustering = nx.clustering(self.undirected_G)
        except Exception:
            clustering = {n: 0 for n in self.G.nodes()}

        # Hub/Authority scores
        try:
            hubs, authorities = nx.hits(self.G, max_iter=100, tol=1e-4)
        except Exception:
            hubs = {n: 0 for n in self.G.nodes()}
            authorities = {n: 0 for n in self.G.nodes()}

        all_features = {}
        for node in self.G.nodes():
            features = self.extract_features(node)
            features["pagerank"] = pagerank.get(node, 0)
            features["betweenness"] = betweenness.get(node, 0)
            features["clustering_coeff"] = clustering.get(node, 0)
            features["hub_score"] = hubs.get(node, 0)
            features["authority_score"] = authorities.get(node, 0)
            all_features[node] = features

        return all_features

    def detect_cycles(self, max_length=5):
        """Detect short cycles (potential fraud rings) using fast BFS on high-degree nodes."""
        cycles = []
        try:
            # Only check high-degree nodes to keep it fast
            high_degree_nodes = [n for n in self.G.nodes() if self.G.degree(n) >= 4]
            visited_cycles = set()

            for start in high_degree_nodes[:50]:  # cap starting nodes
                # BFS to find short paths back to start
                queue = [(start, [start])]
                for _ in range(max_length * len(list(self.G.successors(start)))):
                    if not queue:
                        break
                    current, path = queue.pop(0)
                    if len(path) > max_length:
                        continue
                    for neighbor in self.G.successors(current):
                        if neighbor == start and len(path) >= 3:
                            cycle_key = tuple(sorted(path))
                            if cycle_key not in visited_cycles:
                                visited_cycles.add(cycle_key)
                                cycles.append(list(path))
                            if len(cycles) >= 30:
                                return cycles
                        elif neighbor not in path and len(path) < max_length:
                            queue.append((neighbor, path + [neighbor]))
                    if len(queue) > 500:  # prevent memory blowup
                        queue = queue[:200]
        except Exception:
            pass
        return cycles

    def get_suspicious_subgraphs(self):
        """Identify suspicious subgraph patterns."""
        suspicious = []

        # Star patterns (one node → many)
        for node in self.G.nodes():
            out_deg = self.G.out_degree(node)
            if out_deg >= 10:
                targets = list(self.G.successors(node))
                suspicious.append({
                    "type": "fan_out",
                    "center": node,
                    "connected": targets[:20],
                    "degree": out_deg
                })

        # Dense clusters
        cycles = self.detect_cycles(max_length=5)
        cycle_nodes = set()
        for cycle in cycles:
            cycle_nodes.update(cycle)
            suspicious.append({
                "type": "cycle",
                "nodes": cycle,
                "length": len(cycle)
            })

        return suspicious

    def get_graph_data_for_viz(self, max_nodes=200):
        """Return graph data formatted for D3.js visualization."""
        # Get the most connected nodes for visualization
        node_degrees = dict(self.G.degree())
        top_nodes = sorted(node_degrees, key=node_degrees.get, reverse=True)[:max_nodes]
        top_set = set(top_nodes)

        nodes = []
        for node in top_nodes:
            data = self.G.nodes[node]
            features = self.extract_features(node)
            total_fraud = data.get("out_fraud", 0) + data.get("in_fraud", 0)
            nodes.append({
                "id": node,
                "degree": node_degrees[node],
                "out_amount": round(data.get("out_amount", 0), 2),
                "in_amount": round(data.get("in_amount", 0), 2),
                "community": self._communities.get(node, 0),
                "is_suspicious": total_fraud > 0,
                "fraud_count": total_fraud,
                "pagerank": features.get("pagerank", 0)
            })

        edges = []
        for u, v, data in self.G.edges(data=True):
            if u in top_set and v in top_set:
                edges.append({
                    "source": u,
                    "target": v,
                    "weight": round(data.get("weight", 0), 2),
                    "count": data.get("count", 1),
                    "is_fraud": data.get("fraud_count", 0) > 0
                })

        return {"nodes": nodes, "edges": edges}

    def _default_features(self):
        return {
            "in_degree": 0, "out_degree": 0, "total_degree": 0, "degree_ratio": 0,
            "total_out_amount": 0, "total_in_amount": 0, "net_flow": 0,
            "avg_out_amount": 0, "avg_in_amount": 0, "out_count": 0, "in_count": 0,
            "community_id": -1, "pagerank": 0, "betweenness": 0,
            "clustering_coeff": 0, "hub_score": 0, "authority_score": 0
        }

    @property
    def num_nodes(self):
        return self.G.number_of_nodes()

    @property
    def num_edges(self):
        return self.G.number_of_edges()
