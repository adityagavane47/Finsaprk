"""
backend/core/risk_engine.py — QSTE v2 Banking Risk Evaluation Engine
Signal-to-risk-band mapping + HNDL telemetry assessment.
No blockchain/Web3/ZK.
"""

import logging
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger("qste.risk_engine")


# ── Banking Risk Signals ──────────────────────────────────────────────────
class BankingRiskSignal(str, Enum):
    SSH_BRUTE_FORCE       = "ssh_brute_force"
    GEO_ANOMALY_LOGIN     = "geo_anomaly_login"
    OFF_HOURS_ACCESS      = "off_hours_access"
    HIGH_VALUE_TRANSFER   = "high_value_transfer"
    MULE_PROXIMITY        = "mule_proximity"
    CIPHER_PROBE_DETECTED = "cipher_probe_detected"   # HNDL: active probing detected
    HNDL_LEGACY_CIPHER    = "hndl_legacy_cipher"      # HNDL: session uses legacy cipher
    KILL_CHAIN_STAGE_4    = "kill_chain_exfiltration"
    MALICIOUS_IP          = "malicious_ip_in_path"
    THREAT_INTEL_MATCH    = "threat_intel_ip_match"


# ── Risk Dataclasses ──────────────────────────────────────────────────────
@dataclass
class RiskEvaluation:
    session_id: str
    risk_band: str                              # LOW / MEDIUM / HIGH / CRITICAL
    risk_score: float
    triggered_signals: list[BankingRiskSignal] = field(default_factory=list)
    narrative_hints: list[str]                 = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "session_id":        self.session_id,
            "risk_band":         self.risk_band,
            "risk_score":        self.risk_score,
            "triggered_signals": [s.value for s in self.triggered_signals],
            "narrative_hints":   self.narrative_hints,
        }


@dataclass
class HNDLRiskReport:
    session_id: str
    is_hndl_risk: bool
    cipher_suite: str | None
    cipher_probe_count: int
    recommendation: str
    risk_level: str                             # LOW / MEDIUM / HIGH

    def to_dict(self) -> dict:
        return self.__dict__


# ── Score → Band ──────────────────────────────────────────────────────────
def score_to_band(score: float) -> str:
    if score >= 0.85: return "CRITICAL"
    if score >= 0.65: return "HIGH"
    if score >= 0.40: return "MEDIUM"
    return "LOW"


# ── Risk Engine ───────────────────────────────────────────────────────────
class RiskEngine:

    def evaluate_session_risk(
        self,
        session_id: str,
        graph_features: dict[str, float],
        kill_chain_stage: int,
        risk_score: float,
    ) -> RiskEvaluation:
        """Map feature vector → risk band + triggered signals + narrative."""
        signals: list[BankingRiskSignal] = []
        hints:   list[str]              = []

        if graph_features.get("failed_auth_velocity", 0) > 0.3:
            signals.append(BankingRiskSignal.SSH_BRUTE_FORCE)
            hints.append(f"SSH brute-force: {int(graph_features['failed_auth_velocity'] * 20)} failures")

        if graph_features.get("geo_hop_count", 0) > 0.25:
            signals.append(BankingRiskSignal.GEO_ANOMALY_LOGIN)
            hints.append("Login originated from anomalous geographic region")

        if graph_features.get("off_hours_flag", 0) > 0.5:
            signals.append(BankingRiskSignal.OFF_HOURS_ACCESS)
            hints.append("Account accessed during off-hours window (01:00–05:00)")

        if graph_features.get("tx_amount_deviation", 0) > 0.5:
            signals.append(BankingRiskSignal.HIGH_VALUE_TRANSFER)
            hints.append("Transaction amount significantly deviates from account average")

        if graph_features.get("mule_account_proximity", 0) > 0.5:
            signals.append(BankingRiskSignal.MULE_PROXIMITY)
            hints.append("Funds transferred to a known mule account")

        if graph_features.get("legacy_cipher_flag", 0) > 0.5:
            signals.append(BankingRiskSignal.HNDL_LEGACY_CIPHER)
            hints.append("Session uses legacy cipher (RSA-2048 / AES-128-CBC) — HNDL risk")

        if graph_features.get("malicious_ip_count", 0) > 0:
            signals.append(BankingRiskSignal.MALICIOUS_IP)
            hints.append("Session path includes threat-intelligence flagged IP")

        if graph_features.get("ip_threat_intel_score", 0) > 0.7:
            signals.append(BankingRiskSignal.THREAT_INTEL_MATCH)
            hints.append("Source IP matches known APT threat actor")

        if kill_chain_stage == 4:
            signals.append(BankingRiskSignal.KILL_CHAIN_STAGE_4)
            hints.append("Kill chain reached Stage 4 — EXFILTRATION in progress")

        return RiskEvaluation(
            session_id=session_id,
            risk_band=score_to_band(risk_score),
            risk_score=round(risk_score, 4),
            triggered_signals=signals,
            narrative_hints=hints,
        )

    async def hndl_risk_assessment(self, session_id: str, driver) -> HNDLRiskReport:
        """
        Check if a session is an HNDL (Harvest-Now-Decrypt-Later) risk.
        Criteria:
          1. Session encryption suite is a legacy cipher (RSA-2048, AES-128-CBC)
          2. CipherProbe events existed before session (attacker probed for legacy ciphers)
        """
        cipher_suite = None
        is_hndl      = False
        probe_count  = 0
        risk_level   = "LOW"

        if not driver:
            return HNDLRiskReport(
                session_id=session_id, is_hndl_risk=False, cipher_suite=None,
                cipher_probe_count=0,
                recommendation="Neo4j driver unavailable — cannot assess HNDL risk",
                risk_level="LOW",
            )

        try:
            async with driver.session() as s:
                # Check session cipher
                r = await s.run("""
                    MATCH (ses:UserSession {session_id:$sid})
                    RETURN ses.hndl_flag AS hf, ses.encryption_suite AS enc
                """, sid=session_id)
                row = await r.single()
                if row:
                    cipher_suite = row["enc"]
                    is_hndl      = bool(row["hf"])

                # Count CipherProbe events from same session context
                r = await s.run("""
                    MATCH (cp:CipherProbe {session_id:$sid})
                    RETURN count(cp) AS cnt
                """, sid=session_id)
                row = await r.single()
                if row:
                    probe_count = int(row["cnt"] or 0)

                # Also check if the session IP probed ciphers before
                r = await s.run("""
                    MATCH (ses:UserSession {session_id:$sid})
                    MATCH (cp:CipherProbe {source_ip: ses.source_ip})
                    WHERE cp.probe_timestamp < ses.timestamp
                    RETURN count(cp) AS cnt
                """, sid=session_id)
                row = await r.single()
                if row:
                    probe_count = max(probe_count, int(row["cnt"] or 0))

        except Exception as exc:
            logger.warning("HNDL assessment failed [%s]: %s", session_id, exc)

        # Determine risk level
        if is_hndl and probe_count >= 3:
            risk_level = "HIGH"
        elif is_hndl or probe_count > 0:
            risk_level = "MEDIUM"

        # Recommendation
        if is_hndl:
            rec = (
                f"Session is using {cipher_suite or 'legacy cipher'} which is vulnerable to "
                "Harvest-Now-Decrypt-Later attacks. Immediately migrate this session channel to "
                "NIST FIPS 203 ML-KEM-768 (Kyber) or TLS 1.3 with X25519Kyber768 hybrid. "
                "Rotate all credentials that transited this session."
            )
        elif probe_count > 0:
            rec = (
                f"Source IP performed {probe_count} legacy cipher probe(s) against this account's "
                "endpoint. Ensure TLS 1.3 is enforced and RSA-2048 handshakes are blocked."
            )
        else:
            rec = "No HNDL risk indicators detected for this session."

        return HNDLRiskReport(
            session_id=session_id,
            is_hndl_risk=is_hndl or probe_count > 0,
            cipher_suite=cipher_suite,
            cipher_probe_count=probe_count,
            recommendation=rec,
            risk_level=risk_level,
        )
