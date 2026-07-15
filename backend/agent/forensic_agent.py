"""
backend/agent/forensic_agent.py — QSTE Forensic Intelligence Agent
Handles both DeFi wallet analysis and banking session analysis.
"""

import logging
from dataclasses import dataclass, field

logger = logging.getLogger("qste.forensic_agent")


@dataclass
class ForensicReport:
    wallet_address: str
    risk_level: str
    risk_score: float
    executive_summary: str
    threat_narrative: str
    recommended_actions: list[str] = field(default_factory=list)
    exploit_categories: list[str] = field(default_factory=list)
    signature_matches:  list[dict] = field(default_factory=list)
    # Banking extensions
    session_id: str | None = None
    account_id: str | None = None
    kill_chain_stage: int = 0
    attack_timeline: list[dict] = field(default_factory=list)
    quantum_risk_flag: bool = False

    def to_dict(self) -> dict:
        return self.__dict__


class ForensicAgent:
    def __init__(self):
        logger.info("ForensicAgent initialised")

    # ── DeFi wallet analysis (Galaxy3D backward compat) ─────────────────
    async def analyze(
        self,
        wallet_address: str,
        risk_score: float,
        confidence: float,
        risk_hints: list[str],
        signature_matches: list[dict],
        label: str = "unknown",
    ) -> ForensicReport:
        from agent.llm_engine import generate_forensic_report

        psi_hints = [
            f"[{m.get('name','?').upper()}] {m.get('description','')} (conf: {m.get('confidence',0):.0%})"
            for m in signature_matches
        ]
        raw = await generate_forensic_report(
            wallet_address=wallet_address,
            risk_score=risk_score, label=label,
            risk_hints=risk_hints + psi_hints,
        )
        return ForensicReport(
            wallet_address=wallet_address,
            risk_level=raw.get("risk_level") or self._level(risk_score),
            risk_score=risk_score,
            executive_summary=raw.get("executive_summary", ""),
            threat_narrative=raw.get("threat_narrative", ""),
            recommended_actions=raw.get("recommended_actions", []),
            exploit_categories=raw.get("exploit_categories", [m.get("name") for m in signature_matches]),
            signature_matches=signature_matches,
        )

    # ── Banking session analysis (new) ───────────────────────────────────
    async def analyze_session(
        self,
        session_id: str,
        account_id: str,
        risk_score: float,
        kill_chain_stage: int,
        risk_hints: list[str],
        signature_matches: list[dict],
        quantum_flag: bool = False,
        account_type: str = "savings",
        kyc_tier: int = 2,
    ) -> ForensicReport:
        from agent.llm_engine import generate_soc_report

        psi_hints = [
            f"[{m.get('name','?')}] {m.get('description','')} (conf: {m.get('confidence',0):.0%})"
            for m in signature_matches
        ]
        raw = await generate_soc_report(
            session_id=session_id, account_id=account_id,
            risk_score=risk_score, kill_chain_stage=kill_chain_stage,
            risk_hints=risk_hints + psi_hints,
            quantum_flag=quantum_flag,
            account_type=account_type, kyc_tier=kyc_tier,
        )

        report = ForensicReport(
            wallet_address=account_id,
            risk_level=raw.get("risk_level") or self._level(risk_score),
            risk_score=risk_score,
            executive_summary=raw.get("executive_summary", ""),
            threat_narrative=raw.get("threat_narrative", ""),
            recommended_actions=raw.get("recommended_actions", []),
            exploit_categories=raw.get("exploit_categories", []),
            signature_matches=signature_matches,
            session_id=session_id,
            account_id=account_id,
            kill_chain_stage=kill_chain_stage,
            attack_timeline=raw.get("attack_timeline", []),
            quantum_risk_flag=quantum_flag,
        )
        logger.info("SOC report ready — session=%s level=%s quantum=%s",
                    session_id, report.risk_level, quantum_flag)
        return report

    @staticmethod
    def _level(score: float) -> str:
        return "CRITICAL" if score >= 0.85 else "HIGH" if score >= 0.65 else "MEDIUM" if score >= 0.40 else "LOW"
