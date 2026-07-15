"""
backend/agent/llm_engine.py — QSTE v2 SOC Report Generator
Uses Groq llama-3.1-8b-instant. Local template fallback.
No blockchain/ZK prompts. HNDL treated as cipher telemetry problem.
"""

import json, logging, os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent.parent.parent / ".env")
logger = logging.getLogger("qste.llm_engine")

GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
GROQ_MODEL   = "llama-3.1-8b-instant"


def _score_to_level(score: float) -> str:
    return "CRITICAL" if score >= 0.85 else "HIGH" if score >= 0.65 else "MEDIUM" if score >= 0.40 else "LOW"


async def generate_soc_report(
    session_id: str,
    account_id: str,
    risk_score: float,
    kill_chain_stage: int,
    kill_chain_label: str,
    triggered_signals: list[str],
    narrative_hints: list[str],
    hndl_flag: bool,
    hndl_cipher_suite: str | None,
    account_type: str = "savings",
    kyc_tier: int = 2,
) -> dict:
    risk_level = _score_to_level(risk_score)
    signals_text = "\n".join(f"  • {h}" for h in narrative_hints[:8])
    hndl_block = (
        f"\n⚠ HNDL RISK DETECTED: Session encrypted with {hndl_cipher_suite or 'legacy cipher'}. "
        "Adversary may harvest this encrypted traffic for future quantum decryption. "
        "Recommend immediate migration to NIST FIPS 203 ML-KEM-768 (Kyber) hybrid TLS."
    ) if hndl_flag else ""

    if GROQ_API_KEY:
        try:
            from groq import AsyncGroq
            client = AsyncGroq(api_key=GROQ_API_KEY)
            prompt = f"""You are a Tier-3 SOC Analyst and Banking Fraud Investigator for a commercial bank.

Incident Context:
  Session ID   : {session_id}
  Account      : {account_id} ({account_type}, KYC Tier {kyc_tier})
  Kill Chain   : Stage {kill_chain_stage}/4 — {kill_chain_label}
  Risk Score   : {risk_score:.3f} ({risk_level}){hndl_block}

Detected Signals:
{signals_text}

Write a professional SOC incident report. Respond ONLY with valid JSON (no code fences):
{{
  "executive_summary": "2-sentence summary for CISO",
  "attack_timeline": [
    {{"timestamp": "T+0", "event": "...", "severity": "HIGH"}}
  ],
  "threat_narrative": "3-4 sentence technical narrative for analysts",
  "recommended_actions": ["action 1", "action 2", "action 3"],
  "hndl_quantum_risk_note": "plain language explanation of HNDL risk and cipher migration steps, or empty string if no HNDL"
}}"""

            resp = await client.chat.completions.create(
                model=GROQ_MODEL,
                messages=[{"role": "user", "content": prompt}],
                temperature=0.3, max_tokens=600,
            )
            raw = resp.choices[0].message.content.strip().lstrip("```json").rstrip("```")
            parsed = json.loads(raw)
            return {
                "session_id": session_id, "account_id": account_id,
                "risk_level": risk_level, "risk_score": risk_score,
                "kill_chain_stage": kill_chain_stage,
                "kill_chain_label": kill_chain_label,
                "hndl_flag": hndl_flag,
                **{k: parsed.get(k, "" if k != "attack_timeline" and k != "recommended_actions" else [])
                   for k in ["executive_summary", "attack_timeline",
                              "threat_narrative", "recommended_actions",
                              "hndl_quantum_risk_note"]},
            }
        except Exception as exc:
            logger.warning("Groq call failed (%s) — using fallback", exc)

    return _fallback_report(
        session_id, account_id, risk_score, risk_level,
        kill_chain_stage, kill_chain_label, narrative_hints, hndl_flag, hndl_cipher_suite,
    )


def _fallback_report(sid, acc, score, level, stage, label, hints, hndl_flag, hndl_cipher) -> dict:
    sigs = "; ".join(hints[:3]) if hints else "anomalous session behaviour"
    hndl_note = (
        f"Session used {hndl_cipher or 'RSA-2048'} — a legacy cipher vulnerable to harvest-now-decrypt-later attacks. "
        "All traffic from this session should be treated as potentially compromised. "
        "Migrate to NIST FIPS 203 ML-KEM-768 (Kyber768) or TLS 1.3 with X25519Kyber768 hybrid immediately."
        if hndl_flag else ""
    )
    return {
        "session_id": sid, "account_id": acc,
        "risk_level": level, "risk_score": score,
        "kill_chain_stage": stage, "kill_chain_label": label,
        "hndl_flag": hndl_flag,
        "executive_summary": (
            f"Account {acc} flagged {level} — kill chain reached {label}. "
            f"Immediate investigation required."
        ),
        "attack_timeline": [
            {"timestamp": f"T+{i*5}m", "event": h, "severity": level}
            for i, h in enumerate(hints[:4])
        ],
        "threat_narrative": (
            f"Session {sid} exhibited {len(hints)} correlated threat signals progressing to "
            f"kill-chain stage {stage} ({label}). Primary indicators: {sigs}."
            + (f" {hndl_note}" if hndl_flag else "")
        ),
        "recommended_actions": [
            "Block account and freeze active sessions immediately",
            "Freeze outbound transactions pending investigation",
            "Escalate to Tier-3 SOC and Fraud Prevention team",
            "File SAR (Suspicious Activity Report) within 24 hours",
        ] + (["Migrate all legacy cipher endpoints to ML-KEM-768"] if hndl_flag else []),
        "hndl_quantum_risk_note": hndl_note,
    }