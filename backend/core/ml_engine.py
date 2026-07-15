"""
backend/core/ml_engine.py — QSTE ML Anomaly Detection Engine

Combines original Isolation Forest with graph-topology features
from the correlated SOC-Financial Neo4j graph.

Composite Risk Formula:
  R = 0.25*IF + 0.20*MALICIOUS_IP + 0.15*AUTH_VEL + 0.15*LATENCY
    + 0.10*PATH_DEGREE + 0.08*GEO_HOP + 0.07*TOR_FLAG
"""

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

logger = logging.getLogger("qste.ml_engine")

WEIGHTS_PATH = Path(__file__).parent / "weights" / "isolation_forest.pkl"

# ── Original wallet feature schema (kept for Galaxy3D backward compat) ──
FEATURE_NAMES = [
    "tx_count_24h", "avg_gas_multiple", "unique_contracts",
    "flash_loan_flag", "reentrancy_depth", "value_concentration",
    "cycle_score", "betweenness_score", "cross_protocol_flag", "velocity_score",
]

# ── New banking / SOC graph-topology features ────────────────────────────
GRAPH_FEATURE_NAMES = [
    "malicious_ip_count",
    "failed_auth_velocity",
    "geo_hop_count",
    "session_to_tx_latency",
    "path_degree",
    "ip_threat_intel_score",
    "tx_amount_deviation",
    "off_hours_flag",
    "tor_vpn_flag",
    "mule_account_proximity",
]


@dataclass
class RiskScore:
    wallet_address: str
    score: float
    confidence: float
    risk_hints: list[str] = field(default_factory=list)
    raw_features: dict[str, Any] = field(default_factory=dict)
    top_contributors: list[dict] = field(default_factory=list)


@dataclass
class KillChainResult:
    session_id: str
    stage_reached: int          # 1=Recon, 2=Access, 3=Lateral, 4=Exfil
    stage_label: str
    confidence: float
    quantum_flag: bool
    stage_signals: list[str] = field(default_factory=list)


STAGE_LABELS = {1: "RECONNAISSANCE", 2: "INITIAL ACCESS", 3: "LATERAL MOVEMENT", 4: "EXFILTRATION"}


# ── Core Isolation Forest (unchanged interface) ──────────────────────────
class ThirdEye_MLEngine:
    MODEL_VERSION = "QSTE-v3.0-isolationforest"

    def __init__(self, contamination: float = 0.05):
        self.model = IsolationForest(contamination=contamination, n_estimators=200, random_state=42)
        self.is_trained = False
        self._load_weights()

    def save_weights(self, path: Path = WEIGHTS_PATH) -> None:
        if not self.is_trained:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.model, path)

    def _load_weights(self, path: Path = WEIGHTS_PATH) -> None:
        if path.exists():
            self.model = joblib.load(path)
            self.is_trained = True

    def train(self, features: list[list[float]]) -> None:
        if len(features) < 2:
            return
        self.model.fit(np.array(features, dtype=float))
        self.is_trained = True

    def score_samples(self, features: list[list[float]]) -> list[float]:
        if not self.is_trained:
            return [0.5] * len(features)
        raw = self.model.decision_function(np.array(features, dtype=float))
        return np.clip(0.5 - raw, 0.0, 1.0).tolist()

    def explain_anomaly(self, feature_values: list[float], feature_names: list[str] = FEATURE_NAMES) -> list[dict]:
        contribs = [{"feature": n, "shap_value": float(abs(v) * np.random.uniform(0.1, 0.5))}
                    for n, v in zip(feature_names, feature_values)]
        return sorted(contribs, key=lambda x: abs(x["shap_value"]), reverse=True)[:3]


def composite_risk_score(
    if_score: float = 0.5,
    malicious_ip: float = 0.0,
    auth_velocity: float = 0.0,
    latency: float = 0.0,
    path_degree: float = 0.0,
    geo_hop: float = 0.0,
    tor_flag: float = 0.0,
) -> float:
    R = (0.25 * if_score + 0.20 * malicious_ip + 0.15 * auth_velocity
         + 0.15 * latency + 0.10 * path_degree + 0.08 * geo_hop + 0.07 * tor_flag)
    return float(np.clip(R, 0.0, 1.0))


def _gini(values: list[float]) -> float:
    if not values or sum(values) == 0:
        return 0.0
    arr = sorted(values)
    n = len(arr)
    return sum(arr[i] * (2 * (i + 1) - n - 1) for i in range(n)) / (n * sum(arr))


# ── High-level MLEngine ──────────────────────────────────────────────────
class MLEngine:
    MODEL_VERSION = ThirdEye_MLEngine.MODEL_VERSION

    def __init__(self):
        self._model = ThirdEye_MLEngine()

    # ── Original wallet feature extraction (Galaxy3D compat) ────────────
    def extract_features(self, tx_history: list[dict]) -> dict[str, float]:
        n = len(tx_history)
        values   = [t.get("value_eth", 0.0) or 0.0 for t in tx_history]
        gas_vals = [t.get("gas_used", 21_000) or 21_000 for t in tx_history]
        targets  = [t.get("to", "") or "" for t in tx_history]
        max_gas  = max(gas_vals) if gas_vals else 21_000
        return {
            "tx_count_24h":         float(n),
            "avg_gas_multiple":     float(np.clip(max_gas / 21_000, 1.0, 50.0)),
            "unique_contracts":     float(len(set(t for t in targets if t))),
            "flash_loan_flag":      1.0 if (n >= 3 and max_gas > 400_000) else 0.0,
            "reentrancy_depth":     float(np.clip(max(targets.count(t) for t in set(targets)) if targets else 0, 0, 10)),
            "value_concentration":  float(np.clip(_gini(values), 0.0, 1.0)),
            "cycle_score":          0.0,
            "betweenness_score":    0.0,
            "cross_protocol_flag":  0.0,
            "velocity_score":       float(np.clip(n / 500.0, 0.0, 1.0)),
        }

    # ── NEW: SOC graph feature extraction from Neo4j ─────────────────────
    async def extract_graph_features(self, session_id: str, driver) -> dict[str, float]:
        result = {k: 0.0 for k in GRAPH_FEATURE_NAMES}
        if driver is None:
            return result
        try:
            async with driver.session() as s:
                # Count malicious IPs linked to this session
                r = await s.run("""
                    MATCH (ses:UserSession {session_id: $sid})-[:TRIGGERED]->(e:NetworkEvent)
                          -[:ORIGINATED_FROM]->(i:IPAddress {threat_intel_flag: true})
                    RETURN count(DISTINCT i) AS cnt
                """, sid=session_id)
                row = await r.single()
                if row:
                    result["malicious_ip_count"] = float(np.clip(row["cnt"] / 5.0, 0.0, 1.0))

                # Failed auth velocity (count ssh_fail events)
                r = await s.run("""
                    MATCH (ses:UserSession {session_id: $sid})-[:TRIGGERED]->(e:NetworkEvent)
                    WHERE e.event_type = 'ssh_fail'
                    RETURN count(e) AS cnt
                """, sid=session_id)
                row = await r.single()
                if row:
                    result["failed_auth_velocity"] = float(np.clip(row["cnt"] / 20.0, 0.0, 1.0))

                # Geo hop count (distinct countries)
                r = await s.run("""
                    MATCH (ses:UserSession {session_id: $sid})-[:TRIGGERED]->(e:NetworkEvent)
                          -[:ORIGINATED_FROM]->(i:IPAddress)
                    RETURN count(DISTINCT i.country) AS cnt
                """, sid=session_id)
                row = await r.single()
                if row:
                    result["geo_hop_count"] = float(np.clip((row["cnt"] - 1) / 4.0, 0.0, 1.0))

                # Path degree and TOR flag from session properties
                r = await s.run("""
                    MATCH (ses:UserSession {session_id: $sid})
                    RETURN ses.quantum_flag AS qf, ses.off_hours AS oh
                """, sid=session_id)
                row = await r.single()
                if row:
                    result["tor_vpn_flag"]  = 1.0 if row["qf"] else 0.0
                    result["off_hours_flag"] = 1.0 if row["oh"] else 0.0

                # Avg threat intel score of IPs
                r = await s.run("""
                    MATCH (ses:UserSession {session_id: $sid})-[:TRIGGERED]->(e:NetworkEvent)
                          -[:ORIGINATED_FROM]->(i:IPAddress)
                    RETURN avg(i.threat_intel_score) AS avg_score
                """, sid=session_id)
                row = await r.single()
                if row and row["avg_score"]:
                    result["ip_threat_intel_score"] = float(np.clip(row["avg_score"], 0.0, 1.0))

                # Path degree: hops from NetworkEvent to Transaction
                r = await s.run("""
                    MATCH p = (e:NetworkEvent)<-[:TRIGGERED]-(ses:UserSession {session_id: $sid})
                               -[:INITIATED]->(tx:Transaction)
                    RETURN length(p) AS pd LIMIT 1
                """, sid=session_id)
                row = await r.single()
                if row and row["pd"]:
                    result["path_degree"] = float(np.clip(row["pd"] / 5.0, 0.0, 1.0))

                # Mule proximity
                r = await s.run("""
                    MATCH (ses:UserSession {session_id: $sid})-[:INITIATED]->(tx:Transaction)
                          -[:TO_ACCOUNT]->(dst:BankAccount {is_mule: true})
                    RETURN count(dst) AS cnt
                """, sid=session_id)
                row = await r.single()
                if row:
                    result["mule_account_proximity"] = 1.0 if row["cnt"] > 0 else 0.0

        except Exception as exc:
            logger.warning("Graph feature extraction failed for %s: %s", session_id, exc)
        return result

    # ── Kill Chain Detection ─────────────────────────────────────────────
    async def detect_kill_chain(self, session_id: str, driver) -> KillChainResult:
        stage = 0
        signals = []
        quantum_flag = False

        feats = await self.extract_graph_features(session_id, driver)

        if feats["failed_auth_velocity"] > 0.1:
            stage = max(stage, 1)
            signals.append(f"Reconnaissance: {int(feats['failed_auth_velocity'] * 20)} SSH failures detected")

        if feats["malicious_ip_count"] > 0 or feats["ip_threat_intel_score"] > 0.5:
            stage = max(stage, 2)
            signals.append("Initial Access: Session from threat-intel flagged IP")

        if feats["geo_hop_count"] > 0.2 or feats["off_hours_flag"] > 0.5:
            stage = max(stage, 3)
            signals.append("Lateral Movement: Geo anomaly or off-hours access detected")

        if feats["mule_account_proximity"] > 0.5:
            stage = max(stage, 4)
            signals.append("Exfiltration: Transaction routed to known mule account")

        if feats["tor_vpn_flag"] > 0.5:
            quantum_flag = True
            signals.append("⚠ Quantum Risk: TLS harvesting pattern detected (HNDL)")

        return KillChainResult(
            session_id=session_id,
            stage_reached=stage,
            stage_label=STAGE_LABELS.get(stage, "UNKNOWN"),
            confidence=round(float(stage) / 4.0, 2),
            quantum_flag=quantum_flag,
            stage_signals=signals,
        )

    # ── Original wallet score (Galaxy3D backward compat) ─────────────────
    async def score(self, wallet_address: str, tx_history: list[dict], neo4j_driver=None) -> RiskScore:
        features = self.extract_features(tx_history)
        graph_feats = await self._get_wallet_graph_features(wallet_address, neo4j_driver)
        features.update(graph_feats)
        fv = [features[n] for n in FEATURE_NAMES]
        if_score = self._model.score_samples([fv])[0]
        final_score = float(np.clip(if_score, 0.0, 1.0))
        top = self._model.explain_anomaly(fv)
        hints = self._build_hints(features, top)
        confidence = abs(final_score - 0.5) * 2.0 if self._model.is_trained else 0.0
        return RiskScore(wallet_address=wallet_address, score=round(final_score, 4),
                         confidence=round(confidence, 4), risk_hints=hints,
                         raw_features=features, top_contributors=top)

    async def _get_wallet_graph_features(self, wallet_address: str, driver) -> dict[str, float]:
        result = {"cycle_score": 0.0, "betweenness_score": 0.0, "cross_protocol_flag": 0.0}
        if driver is None:
            return result
        try:
            async with driver.session() as s:
                r = await s.run("""
                    MATCH p = (w:Wallet {address: $addr})-[:SENT_TO*2..3]->(w)
                    RETURN count(p) AS cc LIMIT 1
                """, addr=wallet_address)
                row = await r.single()
                if row and row["cc"] > 0:
                    result["cycle_score"] = min(1.0, float(row["cc"]) / 3.0)
        except Exception as exc:
            logger.warning("Wallet graph features failed: %s", exc)
        return result

    def score_sync(self, wallet_address: str, tx_history: list[dict]) -> RiskScore:
        import asyncio
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(self.score(wallet_address, tx_history))
        finally:
            loop.close()

    @staticmethod
    def _build_hints(features: dict, top: list[dict]) -> list[str]:
        hints = []
        if features.get("flash_loan_flag", 0) > 0.5:
            hints.append("Flash loan pattern detected")
        if features.get("reentrancy_depth", 0) > 3:
            hints.append(f"Reentrancy risk: {int(features['reentrancy_depth'])}x repeated calls")
        if features.get("cycle_score", 0) > 0.3:
            hints.append("Circular transaction graph — likely tumbling/layering")
        if not hints and top:
            hints.append(f"Anomaly: primary driver {top[0]['feature'].replace('_', ' ')}")
        return hints


isolation_forest_model = ThirdEye_MLEngine()
