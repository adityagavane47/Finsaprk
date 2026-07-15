"""
backend/agent/forensic_agent.py — QSTE v2 Forensic Intelligence Agent
Orchestrates ML → Risk → LLM pipeline for banking session analysis.
No blockchain/ZK/wallet analysis.
"""

import logging
from dataclasses import dataclass, field

logger = logging.getLogger("qste.forensic_agent")


@dataclass
class ForensicReport:
    session_id: str
    account_id: str
    risk_level: str                                  # LOW / MEDIUM / HIGH / CRITICAL
    risk_score: float
    kill_chain_stage: int                            # 0–4
    kill_chain_label: str
    executive_summary: str
    threat_narrative: str
    attack_timeline: list[dict]  = field(default_factory=list)
    recommended_actions: list[str] = field(default_factory=list)
    triggered_signals: list[str]   = field(default_factory=list)
    narrative_hints: list[str]     = field(default_factory=list)
    hndl_flag: bool               = False
    hndl_cipher_suite: str | None = None
    hndl_recommendation: str      = ""
    hndl_quantum_risk_note: str   = ""
    graph_features: dict          = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


class ForensicAgent:
    def __init__(self):
        logger.info("ForensicAgent v2 initialised (banking SOC mode)")

    async def analyze_session(
        self,
        session_id: str,
        driver,
        ml_engine=None,
        risk_engine=None,
    ) -> ForensicReport:
        """
        Full 7-step pipeline:
          1. Extract graph features (Neo4j)
          2. Isolation Forest score
          3. Composite risk score
          4. Kill-chain detection
          5. HNDL risk assessment
          6. Risk evaluation (signals + hints)
          7. LLM SOC report (if risk >= 0.65)
        """
        from core.ml_engine import MLEngine, GRAPH_FEATURE_NAMES
        from core.risk_engine import RiskEngine

        ml   = ml_engine   or MLEngine()
        risk = risk_engine or RiskEngine()

        # Step 1 — Graph features
        graph_feats = await ml.extract_graph_features(session_id, driver)
        logger.debug("Features [%s]: %s", session_id, graph_feats)

        # Step 2 — Isolation Forest
        fv     = [graph_feats[n] for n in GRAPH_FEATURE_NAMES]
        if_sc  = ml._if.score(fv)

        # Step 3 — Composite risk
        risk_score = ml.composite_risk_score(graph_feats, if_sc)

        # Step 4 — Kill chain
        kill_chain = await ml.detect_kill_chain(session_id, driver)

        # Step 5 — HNDL
        hndl = await risk.hndl_risk_assessment(session_id, driver)

        # Step 6 — Risk evaluation
        eval_ = risk.evaluate_session_risk(
            session_id=session_id,
            graph_features=graph_feats,
            kill_chain_stage=kill_chain.stage_reached,
            risk_score=risk_score,
        )

        # Fetch account metadata
        account_id   = "UNKNOWN"
        account_type = "savings"
        kyc_tier     = 2
        try:
            async with driver.session() as s:
                r = await s.run("""
                    MATCH (a:BankAccount)-[:OWNS]->(ses:UserSession {session_id:$sid})
                    RETURN a.account_id AS acc, a.account_type AS atype, a.kyc_tier AS tier
                    LIMIT 1
                """, sid=session_id)
                row = await r.single()
                if row:
                    account_id   = row["acc"] or "UNKNOWN"
                    account_type = row["atype"] or "savings"
                    kyc_tier     = int(row["tier"] or 2)
        except Exception as exc:
            logger.warning("Account fetch failed [%s]: %s", session_id, exc)

        # Step 7 — LLM report (conditional)
        llm_out = {}
        if risk_score >= 0.65:
            from agent.llm_engine import generate_soc_report
            llm_out = await generate_soc_report(
                session_id=session_id,
                account_id=account_id,
                risk_score=risk_score,
                kill_chain_stage=kill_chain.stage_reached,
                kill_chain_label=kill_chain.stage_label,
                triggered_signals=[s.value for s in eval_.triggered_signals],
                narrative_hints=eval_.narrative_hints + kill_chain.stage_signals,
                hndl_flag=hndl.is_hndl_risk,
                hndl_cipher_suite=hndl.cipher_suite,
                account_type=account_type,
                kyc_tier=kyc_tier,
            )

        # Persist back to Neo4j
        try:
            async with driver.session() as s:
                await s.run("""
                    MATCH (ses:UserSession {session_id:$sid})
                    SET ses.risk_score=$rs, ses.kill_chain_stage=$kc,
                        ses.hndl_flag=$hf, ses.last_analyzed=datetime()
                """, sid=session_id, rs=risk_score,
                    kc=kill_chain.stage_reached, hf=hndl.is_hndl_risk)
        except Exception as exc:
            logger.warning("Persist failed [%s]: %s", session_id, exc)

        report = ForensicReport(
            session_id=session_id,
            account_id=account_id,
            risk_level=eval_.risk_band,
            risk_score=round(risk_score, 4),
            kill_chain_stage=kill_chain.stage_reached,
            kill_chain_label=kill_chain.stage_label,
            executive_summary=llm_out.get("executive_summary", eval_.narrative_hints[0] if eval_.narrative_hints else ""),
            threat_narrative=llm_out.get("threat_narrative", " ".join(eval_.narrative_hints)),
            attack_timeline=llm_out.get("attack_timeline", []),
            recommended_actions=llm_out.get("recommended_actions", [
                "Block account and escalate to Fraud Prevention",
                "Freeze active sessions",
                "File SAR report",
            ]),
            triggered_signals=[s.value for s in eval_.triggered_signals],
            narrative_hints=eval_.narrative_hints,
            hndl_flag=hndl.is_hndl_risk,
            hndl_cipher_suite=hndl.cipher_suite,
            hndl_recommendation=hndl.recommendation,
            hndl_quantum_risk_note=llm_out.get("hndl_quantum_risk_note", hndl.recommendation),
            graph_features=graph_feats,
        )

        logger.info("ForensicReport [%s]: risk=%.3f level=%s hndl=%s stage=%d",
                    session_id, risk_score, eval_.risk_band,
                    hndl.is_hndl_risk, kill_chain.stage_reached)
        return report
