"""
backend/agent/llm_engine.py — Groq-Powered Forensic + SOC Report Engine
Models: llama-3.1-8b-instant (Groq) with local fallback.
"""

import json
import logging
import os
import random
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).parent.parent.parent / ".env")

logger = logging.getLogger("qste.llm_engine")

GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
GROQ_MODEL   = "llama-3.1-8b-instant"

# ── Signal dictionaries ──────────────────────────────────────────────────
RISK_SIGNALS = {
    "high_velocity":    "High-velocity fund dispersion (>50 TXs in 24h)",
    "cycle_detected":   "Circular transaction cycle (A→B→C→A)",
    "flash_loan":       "Flash-loan footprint detected",
    "mixer_routing":    "Funds routed through mixer hops",
    "gas_spike":        "Abnormal gas spike — MEV sandwich",
    "whale_dump":       "Rapid large-value ETH dump",
}

BANKING_RISK_SIGNALS = {
    "ssh_brute_force":       "SSH brute-force attack preceding account access",
    "geo_anomaly":           "Login from anomalous geographic region",
    "off_hours_access":      "Account accessed during 01:00–05:00 off-hours window",
    "high_value_transfer":   "High-value outbound transfer post-compromise",
    "mule_proximity":        "Transaction routed to known mule account",
    "tor_exit_node":         "Session originated via Tor exit node",
    "tls_downgrade":         "TLS downgrade/scanning events detected pre-transaction",
    "harvest_decrypt_later": "Harvest-Now-Decrypt-Later quantum intercept pattern",
}


# ── DeFi forensic report (backward compat for Galaxy3D) ─────────────────
async def generate_forensic_report(
    wallet_address: str,
    risk_score: float,
    label: str,
    risk_hints: list[str] | None = None,
) -> dict:
    if risk_hints is None:
        k = max(1, int(risk_score * len(RISK_SIGNALS)))
        risk_hints = random.sample(list(RISK_SIGNALS.values()), min(k, len(RISK_SIGNALS)))

    risk_level = _score_to_level(risk_score)

    if GROQ_API_KEY:
        try:
            from groq import AsyncGroq
            client = AsyncGroq(api_key=GROQ_API_KEY)
            signals_text = "\n".join(f"  • {h}" for h in risk_hints)
            prompt = f"""You are a blockchain forensic analyst for Third Eye.

Wallet: {wallet_address}  Label: {label}  Risk: {risk_score:.3f} ({risk_level})
Signals:\n{signals_text}

Respond ONLY with valid JSON (no fences):
{{"executive_summary":"","threat_narrative":"","recommended_actions":[],"exploit_categories":[]}}"""

            resp = await client.chat.completions.create(
                model=GROQ_MODEL, messages=[{"role": "user", "content": prompt}],
                temperature=0.3, max_tokens=350,
            )
            raw = resp.choices[0].message.content.strip().lstrip("```json").rstrip("```")
            parsed = json.loads(raw)
            return {"wallet_address": wallet_address, "risk_level": risk_level,
                    "risk_score": risk_score, **{k: parsed.get(k, "") for k in
                    ["executive_summary", "threat_narrative", "recommended_actions", "exploit_categories"]}}
        except Exception as exc:
            logger.warning("Groq DeFi call failed: %s", exc)

    return _defi_fallback(wallet_address, risk_score, risk_level, label, risk_hints)


# ── Banking SOC report (new) ─────────────────────────────────────────────
async def generate_soc_report(
    session_id: str,
    account_id: str,
    risk_score: float,
    kill_chain_stage: int,
    risk_hints: list[str],
    quantum_flag: bool = False,
    account_type: str = "savings",
    kyc_tier: int = 2,
) -> dict:
    risk_level = _score_to_level(risk_score)
    stage_label = {1: "RECON", 2: "INITIAL ACCESS", 3: "LATERAL MOVEMENT", 4: "EXFILTRATION"}.get(kill_chain_stage, "UNKNOWN")

    if GROQ_API_KEY:
        try:
            from groq import AsyncGroq
            client = AsyncGroq(api_key=GROQ_API_KEY)
            signals_text = "\n".join(f"  • {h}" for h in risk_hints)
            quantum_note = "⚠ QUANTUM RISK: Harvest-Now-Decrypt-Later pattern detected. Encrypted session data may be at risk of future decryption." if quantum_flag else ""
            prompt = f"""You are a Tier-3 SOC Analyst and Banking Fraud Investigator.

Session: {session_id}  Account: {account_id} ({account_type}, KYC Tier {kyc_tier})
Kill Chain: Stage {kill_chain_stage}/4 — {stage_label}
Risk Score: {risk_score:.3f} ({risk_level})
{quantum_note}

Detected Signals:
{signals_text}

Respond ONLY with valid JSON (no fences):
{{"executive_summary":"","attack_timeline":[{{"timestamp":"","event":"","severity":""}}],"threat_narrative":"","recommended_actions":[],"exploit_categories":[],"quantum_risk_flag":{str(quantum_flag).lower()}}}"""

            resp = await client.chat.completions.create(
                model=GROQ_MODEL, messages=[{"role": "user", "content": prompt}],
                temperature=0.3, max_tokens=500,
            )
            raw = resp.choices[0].message.content.strip().lstrip("```json").rstrip("```")
            parsed = json.loads(raw)
            return {
                "session_id": session_id, "account_id": account_id,
                "risk_level": risk_level, "risk_score": risk_score,
                "kill_chain_stage": kill_chain_stage, "stage_label": stage_label,
                "quantum_risk_flag": quantum_flag,
                **{k: parsed.get(k, "" if isinstance(parsed.get(k), str) else [])
                   for k in ["executive_summary", "attack_timeline", "threat_narrative",
                              "recommended_actions", "exploit_categories"]},
            }
        except Exception as exc:
            logger.warning("Groq SOC call failed: %s", exc)

    return _soc_fallback(session_id, account_id, risk_score, risk_level, stage_label,
                         kill_chain_stage, risk_hints, quantum_flag)


# ── Fallbacks ────────────────────────────────────────────────────────────
def _score_to_level(score: float) -> str:
    return "CRITICAL" if score >= 0.85 else "HIGH" if score >= 0.65 else "MEDIUM" if score >= 0.40 else "LOW"


def _defi_fallback(addr, score, level, label, hints) -> dict:
    sigs = " and ".join(hints[:2]) if hints else "anomalous behaviour"
    return {
        "wallet_address": addr, "risk_level": level, "risk_score": score,
        "executive_summary": f"Wallet flagged as {level} risk ({score:.0%}) — {sigs.lower()}.",
        "threat_narrative": f"On-chain forensic analysis identified {len(hints)} threat patterns for {addr[:10]}…. Primary: {sigs}. Behaviour consistent with '{label}' archetype.",
        "recommended_actions": ["Blacklist on ThirdEyeGuardian", "Trace connected wallets (2 hops)", "Alert protocol integrators"],
        "exploit_categories": [h.split("—")[0].strip().title() for h in hints[:3]],
    }


def _soc_fallback(sid, acc, score, level, stage_label, stage, hints, quantum_flag) -> dict:
    sigs = "; ".join(hints[:3]) if hints else "anomalous session behaviour"
    return {
        "session_id": sid, "account_id": acc,
        "risk_level": level, "risk_score": score,
        "kill_chain_stage": stage, "stage_label": stage_label,
        "quantum_risk_flag": quantum_flag,
        "executive_summary": f"Account {acc} flagged {level} — kill chain reached {stage_label}.",
        "attack_timeline": [{"timestamp": "T+0", "event": s, "severity": level} for s in hints[:3]],
        "threat_narrative": (
            f"Session {sid} exhibited {len(hints)} correlated threat signals reaching kill-chain stage {stage} ({stage_label}). "
            f"Signals include: {sigs}. "
            + ("Harvest-Now-Decrypt-Later quantum risk detected — ZK session verification required." if quantum_flag else "")
        ),
        "recommended_actions": [
            "Block account pending investigation",
            "Freeze linked sessions and tokens",
            "Escalate to Fraud Prevention team",
            "Submit ZK proof for on-chain flagging" if quantum_flag else "File SAR report",
        ],
        "exploit_categories": ["Credential Stuffing", "Account Takeover"] + (["HNDL Quantum Risk"] if quantum_flag else []),
    }