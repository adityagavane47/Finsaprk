"""
backend/core/ml_engine.py — QSTE v2 Isolation Forest Detection Engine

Sole detection algorithm: scikit-learn IsolationForest.
Features are extracted from the Neo4j SOC-Financial correlation graph.
HNDL is detected via `legacy_cipher_flag` — no ZK, no blockchain.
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

# ── 10-feature schema for banking SOC graph ───────────────────────────────
GRAPH_FEATURE_NAMES: list[str] = [
    "malicious_ip_count",       # 0: distinct threat-intel IPs / 5
    "failed_auth_velocity",     # 1: SSH fail count / 20
    "geo_hop_count",            # 2: distinct countries / 4
    "session_to_tx_latency",    # 3: 1 - (latency_mins / 60), fast = suspicious
    "path_degree",              # 4: event→session→tx hop count / 5
    "ip_threat_intel_score",    # 5: avg threat score of all IPs in path
    "tx_amount_deviation",      # 6: z-score of tx amount vs account avg / 5 (clipped)
    "off_hours_flag",           # 7: binary 0/1 (login 01:00–05:00)
    "legacy_cipher_flag",       # 8: binary 0/1 (RSA-2048/AES-128 = HNDL signal)
    "mule_account_proximity",   # 9: binary 0/1 (tx destination = known mule)
]

# Weights for composite risk (must sum to 1.0)
FEATURE_WEIGHTS: dict[str, float] = {
    "if_score":              0.25,
    "malicious_ip_count":    0.20,
    "failed_auth_velocity":  0.15,
    "session_to_tx_latency": 0.15,
    "path_degree":           0.10,
    "geo_hop_count":         0.08,
    "legacy_cipher_flag":    0.07,
}

STAGE_LABELS = {0: "NONE", 1: "RECONNAISSANCE", 2: "INITIAL ACCESS", 3: "LATERAL MOVEMENT", 4: "EXFILTRATION"}


# ── Dataclasses ───────────────────────────────────────────────────────────
@dataclass
class KillChainResult:
    session_id: str
    stage_reached: int
    stage_label: str
    confidence: float
    hndl_flag: bool
    stage_signals: list[str] = field(default_factory=list)


@dataclass
class RiskScore:
    entity_id: str
    score: float
    confidence: float
    risk_hints: list[str] = field(default_factory=list)
    raw_features: dict[str, Any] = field(default_factory=dict)


# ── IsolationForest wrapper ───────────────────────────────────────────────
class IFModel:
    """Thin wrapper around sklearn IsolationForest with save/load."""

    def __init__(self, contamination: float = 0.10):
        self.model = IsolationForest(
            contamination=contamination, n_estimators=200,
            max_features=1.0, random_state=42, n_jobs=-1,
        )
        self.is_trained = False
        self._try_load()

    def _try_load(self, path: Path = WEIGHTS_PATH) -> None:
        if path.exists():
            try:
                self.model = joblib.load(path)
                self.is_trained = True
                logger.info("IsolationForest weights loaded from %s", path)
            except Exception as exc:
                logger.warning("Could not load weights: %s", exc)

    def save(self, path: Path = WEIGHTS_PATH) -> None:
        if not self.is_trained:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.model, path)
        logger.info("IsolationForest weights saved → %s", path)

    def train(self, feature_matrix: list[list[float]]) -> None:
        if len(feature_matrix) < 5:
            logger.warning("Too few samples to train (%d)", len(feature_matrix))
            return
        self.model.fit(np.array(feature_matrix, dtype=float))
        self.is_trained = True
        logger.info("IsolationForest trained on %d samples", len(feature_matrix))

    def score(self, feature_vector: list[float]) -> float:
        """Return anomaly score 0–1. Higher = more anomalous."""
        if not self.is_trained:
            return 0.5
        raw = self.model.decision_function(np.array([feature_vector], dtype=float))
        return float(np.clip(0.5 - raw[0], 0.0, 1.0))

    def score_batch(self, matrix: list[list[float]]) -> list[float]:
        if not self.is_trained:
            return [0.5] * len(matrix)
        raw = self.model.decision_function(np.array(matrix, dtype=float))
        return np.clip(0.5 - raw, 0.0, 1.0).tolist()


# ── Main MLEngine ─────────────────────────────────────────────────────────
class MLEngine:
    MODEL_VERSION = "QSTE-v2.0-isolation-forest"

    def __init__(self):
        self._if = IFModel()

    # ── Feature Extraction ──────────────────────────────────────────────
    async def extract_graph_features(self, session_id: str, driver) -> dict[str, float]:
        """Run 10 targeted Cypher queries to build the feature vector."""
        feats = {k: 0.0 for k in GRAPH_FEATURE_NAMES}
        if driver is None:
            return feats
        try:
            async with driver.session() as s:

                # 1. malicious_ip_count
                r = await s.run("""
                    MATCH (ses:UserSession {session_id:$sid})-[:TRIGGERED]->
                          (e:NetworkEvent)-[:ORIGINATED_FROM]->(i:IPAddress {threat_intel_flag:true})
                    RETURN count(DISTINCT i) AS cnt
                """, sid=session_id)
                row = await r.single()
                if row: feats["malicious_ip_count"] = float(np.clip(row["cnt"] / 5.0, 0, 1))

                # 2. failed_auth_velocity
                r = await s.run("""
                    MATCH (ses:UserSession {session_id:$sid})-[:TRIGGERED]->
                          (e:NetworkEvent {event_type:'ssh_fail'})
                    RETURN count(e) AS cnt
                """, sid=session_id)
                row = await r.single()
                if row: feats["failed_auth_velocity"] = float(np.clip(row["cnt"] / 20.0, 0, 1))

                # 3. geo_hop_count
                r = await s.run("""
                    MATCH (ses:UserSession {session_id:$sid})-[:TRIGGERED]->
                          (e:NetworkEvent)-[:ORIGINATED_FROM]->(i:IPAddress)
                    RETURN count(DISTINCT i.country) AS cnt
                """, sid=session_id)
                row = await r.single()
                if row: feats["geo_hop_count"] = float(np.clip((row["cnt"] - 1) / 4.0, 0, 1))

                # 4. session_to_tx_latency (fast = suspicious → higher score)
                r = await s.run("""
                    MATCH (ses:UserSession {session_id:$sid})-[:INITIATED]->(tx:Transaction)
                    RETURN
                        duration.between(datetime(ses.timestamp), datetime(tx.timestamp)).minutes
                        AS latency_mins
                    LIMIT 1
                """, sid=session_id)
                row = await r.single()
                if row and row["latency_mins"] is not None:
                    lm = float(max(0, row["latency_mins"]))
                    feats["session_to_tx_latency"] = float(np.clip(1.0 - lm / 60.0, 0, 1))

                # 5. path_degree
                r = await s.run("""
                    MATCH p = (e:NetworkEvent)<-[:TRIGGERED]-(ses:UserSession {session_id:$sid})
                               -[:INITIATED]->(tx:Transaction)
                    RETURN length(p) AS pd LIMIT 1
                """, sid=session_id)
                row = await r.single()
                if row and row["pd"]: feats["path_degree"] = float(np.clip(row["pd"] / 5.0, 0, 1))

                # 6. ip_threat_intel_score
                r = await s.run("""
                    MATCH (ses:UserSession {session_id:$sid})-[:TRIGGERED]->
                          (e:NetworkEvent)-[:ORIGINATED_FROM]->(i:IPAddress)
                    RETURN avg(i.threat_intel_score) AS avg_score
                """, sid=session_id)
                row = await r.single()
                if row and row["avg_score"]:
                    feats["ip_threat_intel_score"] = float(np.clip(row["avg_score"], 0, 1))

                # 7. tx_amount_deviation (z-score normalised)
                r = await s.run("""
                    MATCH (a:BankAccount)-[:OWNS]->(ses:UserSession {session_id:$sid})
                           -[:INITIATED]->(tx:Transaction)
                    RETURN tx.amount AS amt, a.avg_tx_amount AS avg_amt LIMIT 1
                """, sid=session_id)
                row = await r.single()
                if row and row["avg_amt"] and row["avg_amt"] > 0:
                    z = abs(row["amt"] - row["avg_amt"]) / row["avg_amt"]
                    feats["tx_amount_deviation"] = float(np.clip(z / 5.0, 0, 1))

                # 8. off_hours_flag
                r = await s.run("""
                    MATCH (ses:UserSession {session_id:$sid})
                    RETURN ses.off_hours AS oh
                """, sid=session_id)
                row = await r.single()
                if row: feats["off_hours_flag"] = 1.0 if row["oh"] else 0.0

                # 9. legacy_cipher_flag (HNDL signal)
                r = await s.run("""
                    MATCH (ses:UserSession {session_id:$sid})
                    RETURN ses.hndl_flag AS hf,
                           ses.encryption_suite AS enc
                """, sid=session_id)
                row = await r.single()
                if row:
                    feats["legacy_cipher_flag"] = 1.0 if row["hf"] else 0.0

                # 10. mule_account_proximity
                r = await s.run("""
                    MATCH (ses:UserSession {session_id:$sid})-[:INITIATED]->
                          (tx:Transaction)-[:TO_ACCOUNT]->(dst:BankAccount {is_mule:true})
                    RETURN count(dst) AS cnt
                """, sid=session_id)
                row = await r.single()
                if row: feats["mule_account_proximity"] = 1.0 if row["cnt"] > 0 else 0.0

        except Exception as exc:
            logger.warning("Feature extraction failed [%s]: %s", session_id, exc)

        return feats

    # ── Kill Chain Detection ────────────────────────────────────────────
    async def detect_kill_chain(self, session_id: str, driver) -> KillChainResult:
        feats = await self.extract_graph_features(session_id, driver)
        stage, signals, hndl = 0, [], False

        if feats["failed_auth_velocity"] > 0.1:
            stage = max(stage, 1)
            n = int(feats["failed_auth_velocity"] * 20)
            signals.append(f"Reconnaissance: {n} SSH failures detected from foreign IP")

        if feats["malicious_ip_count"] > 0 or feats["ip_threat_intel_score"] > 0.5:
            stage = max(stage, 2)
            signals.append("Initial Access: Session established from threat-intel flagged IP")

        if feats["geo_hop_count"] > 0.2 or feats["off_hours_flag"] > 0.5:
            stage = max(stage, 3)
            signals.append("Lateral Movement: Geo anomaly or off-hours login detected")

        if feats["mule_account_proximity"] > 0.5:
            stage = max(stage, 4)
            signals.append("Exfiltration: Transaction routed to known mule account")

        if feats["legacy_cipher_flag"] > 0.5:
            hndl = True
            signals.append(
                "⚠ HNDL Risk: Session uses legacy RSA-2048/AES-128 cipher — "
                "adversary may harvest encrypted traffic for future quantum decryption. "
                "Recommend migration to NIST FIPS 203 ML-KEM-768."
            )
            # Also check CipherProbe nodes
            if driver:
                try:
                    async with driver.session() as s:
                        r = await s.run("""
                            MATCH (ses:UserSession {session_id:$sid})
                            MATCH (cp:CipherProbe {session_id:$sid})
                            RETURN count(cp) AS cnt
                        """, sid=session_id)
                        row = await r.single()
                        if row and row["cnt"] > 0:
                            signals.append(
                                f"HNDL Confirmation: {row['cnt']} cipher probe events "
                                f"targeting RSA-2048 recorded before this session"
                            )
                except Exception:
                    pass

        return KillChainResult(
            session_id=session_id,
            stage_reached=stage,
            stage_label=STAGE_LABELS.get(stage, "UNKNOWN"),
            confidence=round(stage / 4.0, 2),
            hndl_flag=hndl,
            stage_signals=signals,
        )

    # ── Composite Risk Score ────────────────────────────────────────────
    def composite_risk_score(self, feature_vector: dict[str, float], if_score: float = 0.5) -> float:
        W = FEATURE_WEIGHTS
        R = (
            W["if_score"]              * if_score
            + W["malicious_ip_count"]  * feature_vector.get("malicious_ip_count", 0)
            + W["failed_auth_velocity"]* feature_vector.get("failed_auth_velocity", 0)
            + W["session_to_tx_latency"]*feature_vector.get("session_to_tx_latency", 0)
            + W["path_degree"]         * feature_vector.get("path_degree", 0)
            + W["geo_hop_count"]       * feature_vector.get("geo_hop_count", 0)
            + W["legacy_cipher_flag"]  * feature_vector.get("legacy_cipher_flag", 0)
        )
        return float(np.clip(R, 0.0, 1.0))

    # ── Full session scoring ────────────────────────────────────────────
    async def score_session(self, session_id: str, driver) -> RiskScore:
        feats = await self.extract_graph_features(session_id, driver)
        fv    = [feats[n] for n in GRAPH_FEATURE_NAMES]
        if_sc = self._if.score(fv)
        risk  = self.composite_risk_score(feats, if_sc)
        hints = self._build_hints(feats, if_sc)
        conf  = abs(risk - 0.5) * 2.0
        return RiskScore(entity_id=session_id, score=round(risk, 4),
                         confidence=round(conf, 4), risk_hints=hints, raw_features=feats)

    # ── Training ───────────────────────────────────────────────────────
    async def train_on_seed_data(self, driver) -> int:
        """Pull all seeded sessions, extract features, retrain IF, save weights."""
        logger.info("Fetching seeded sessions for training…")
        async with driver.session() as s:
            r = await s.run("MATCH (ses:UserSession) RETURN ses.session_id AS sid")
            rows = await r.data()

        matrix, sids = [], []
        for row in rows:
            sid = row.get("sid")
            if not sid:
                continue
            feats = await self.extract_graph_features(sid, driver)
            matrix.append([feats[n] for n in GRAPH_FEATURE_NAMES])
            sids.append(sid)

        if matrix:
            self._if.train(matrix)
            self._if.save()
            logger.info("Trained on %d sessions", len(matrix))

        return len(matrix)

    @staticmethod
    def _build_hints(feats: dict, if_sc: float) -> list[str]:
        hints = []
        if feats.get("legacy_cipher_flag", 0) > 0.5:
            hints.append("Legacy cipher (RSA-2048/AES-128) detected — HNDL risk")
        if feats.get("mule_account_proximity", 0) > 0.5:
            hints.append("Transaction routed to known mule account")
        if feats.get("failed_auth_velocity", 0) > 0.3:
            n = int(feats["failed_auth_velocity"] * 20)
            hints.append(f"High SSH failure rate ({n} failures)")
        if feats.get("off_hours_flag", 0) > 0.5:
            hints.append("Off-hours login (01:00–05:00)")
        if if_sc > 0.7:
            hints.append(f"Isolation Forest anomaly score: {if_sc:.2f}")
        return hints or ["No strong individual signal — composite pattern anomalous"]
