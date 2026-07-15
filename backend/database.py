"""
backend/database.py — QSTE v2 Neo4j Schema
Traditional banking SOC + fraud correlation graph.
No blockchain/Web3/ZK components.

Nodes: NetworkEvent, IPAddress, CipherProbe, UserSession, BankAccount, Transaction
"""

import logging
import os
from typing import Any

from dotenv import load_dotenv
from neo4j import AsyncGraphDatabase, AsyncDriver

load_dotenv()
logger = logging.getLogger("qste.database")

_driver: AsyncDriver | None = None

NEO4J_URI      = os.getenv("NEO4J_URI",     "neo4j://127.0.0.1:7687")
NEO4J_USER     = os.getenv("NEO4J_USER",    "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD","password")
NEO4J_DATABASE = os.getenv("NEO4J_DATABASE","neo4j")


def get_driver() -> AsyncDriver:
    global _driver
    if _driver is None:
        auth = (NEO4J_USER, NEO4J_PASSWORD)
        _driver = AsyncGraphDatabase.driver(NEO4J_URI, auth=auth)
        logger.info("Neo4j driver initialised → %s", NEO4J_URI)
    return _driver


async def close_driver() -> None:
    global _driver
    if _driver:
        await _driver.close()
        _driver = None


# ── Schema Constraints & Indexes ─────────────────────────────────────────
SCHEMA_STATEMENTS = [
    # NetworkEvent
    "CREATE CONSTRAINT ne_id IF NOT EXISTS FOR (e:NetworkEvent) REQUIRE e.event_id IS UNIQUE",
    # IPAddress
    "CREATE CONSTRAINT ip_addr IF NOT EXISTS FOR (i:IPAddress) REQUIRE i.ip IS UNIQUE",
    # CipherProbe (HNDL telemetry)
    "CREATE CONSTRAINT cp_id IF NOT EXISTS FOR (c:CipherProbe) REQUIRE c.probe_id IS UNIQUE",
    # UserSession
    "CREATE CONSTRAINT ses_id IF NOT EXISTS FOR (s:UserSession) REQUIRE s.session_id IS UNIQUE",
    # BankAccount
    "CREATE CONSTRAINT acc_id IF NOT EXISTS FOR (a:BankAccount) REQUIRE a.account_id IS UNIQUE",
    # Transaction
    "CREATE CONSTRAINT tx_id IF NOT EXISTS FOR (t:Transaction) REQUIRE t.tx_id IS UNIQUE",
    # Performance indexes
    "CREATE INDEX ne_ts IF NOT EXISTS FOR (e:NetworkEvent) ON (e.timestamp)",
    "CREATE INDEX ses_risk IF NOT EXISTS FOR (s:UserSession) ON (s.risk_score)",
    "CREATE INDEX tx_ts IF NOT EXISTS FOR (t:Transaction) ON (t.timestamp)",
    "CREATE INDEX ip_threat IF NOT EXISTS FOR (i:IPAddress) ON (i.threat_intel_flag)",
]


async def apply_schema() -> None:
    driver = get_driver()
    async with driver.session(database=NEO4J_DATABASE) as s:
        for stmt in SCHEMA_STATEMENTS:
            try:
                await s.run(stmt)
            except Exception as exc:
                logger.warning("Schema stmt skipped (%s): %s", stmt[:50], exc)
    logger.info("Neo4j schema applied — %d statements", len(SCHEMA_STATEMENTS))


# ── Generic Query Helper ──────────────────────────────────────────────────
async def run_query(cypher: str, params: dict | None = None) -> list[dict[str, Any]]:
    driver = get_driver()
    async with driver.session(database=NEO4J_DATABASE) as s:
        result = await s.run(cypher, params or {})
        return await result.data()


# ── Node Definitions (docstrings only — actual creation via Cypher MERGE) ─
"""
NetworkEvent {
    event_id: str (unique)
    event_type: ssh_fail | ssh_success | port_scan | tls_scan | cipher_probe
    severity: CRITICAL | HIGH | MEDIUM | LOW
    timestamp: ISO-8601 str
    source_ip: str
    destination_ip: str | None
    session_id: str | None
    cipher_suite: str | None        e.g. RSA-2048, AES-128-CBC, ML-KEM-768
    protocol: str | None            e.g. SSH, TLS/1.2, TLS/1.3
    is_legacy_cipher: bool          True if cipher is pre-NIST-PQC
    seeded: bool
}

IPAddress {
    ip: str (unique)
    country: str
    asn: str | None
    threat_intel_score: float 0–1
    threat_intel_flag: bool
    is_known_apt: bool
    seeded: bool
}

CipherProbe {
    probe_id: str (unique)
    source_ip: str
    target_ip: str
    cipher_targeted: str            e.g. RSA-2048
    probe_timestamp: ISO-8601 str
    session_id: str | None
    seeded: bool
}

UserSession {
    session_id: str (unique)
    account_id: str
    source_ip: str
    login_channel: web | mobile | api
    auth_method: password | otp | biometric
    timestamp: ISO-8601 str
    risk_score: float | None
    kill_chain_stage: int 0–4
    attack_type: str | None         e.g. credential_stuffing, hndl, insider_threat
    hndl_flag: bool                 True if session uses / was targeted by legacy cipher
    encryption_suite: str | None    cipher suite negotiated in this session
    off_hours: bool
    last_analyzed: datetime | None
    seeded: bool
}

BankAccount {
    account_id: str (unique)
    account_type: savings | current | salary
    kyc_tier: int 1–3
    risk_band: low | medium | high
    is_mule: bool
    avg_tx_amount: float
    seeded: bool
}

Transaction {
    tx_id: str (unique)
    amount: float
    currency: str
    channel: netbanking | upi | swift | neft | rtgs
    timestamp: ISO-8601 str
    risk_score: float | None
    session_id: str | None
    is_flagged: bool
    seeded: bool
}

Relationships:
  (NetworkEvent)-[:ORIGINATED_FROM]->(IPAddress)
  (CipherProbe)-[:ORIGINATED_FROM]->(IPAddress)
  (UserSession)-[:TRIGGERED]->(NetworkEvent)
  (BankAccount)-[:OWNS]->(UserSession)
  (UserSession)-[:INITIATED]->(Transaction)
  (Transaction)-[:FROM_ACCOUNT]->(BankAccount)
  (Transaction)-[:TO_ACCOUNT]->(BankAccount)
  (IPAddress)-[:PROBED_CIPHER]->(CipherProbe)
"""
