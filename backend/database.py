"""
backend/database.py — Neo4j Connection Layer (QSTE Extended)
Adds nodes: NetworkEvent, IPAddress, UserSession, BankAccount, Transaction
"""

import logging
import os
from dotenv import load_dotenv
from neo4j import AsyncGraphDatabase, AsyncDriver, AsyncSession

load_dotenv()
logger = logging.getLogger("qste.database")

NEO4J_URI      = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_AUTH_RAW = os.getenv("NEO4J_AUTH", "neo4j/password")
NEO4J_DATABASE = os.getenv("NEO4J_DATABASE", "qste-db")

_username, _password = NEO4J_AUTH_RAW.split("/", 1)
NEO4J_AUTH = (_username, _password)
_driver: AsyncDriver | None = None


def get_driver() -> AsyncDriver:
    global _driver
    if _driver is None:
        _driver = AsyncGraphDatabase.driver(
            NEO4J_URI, auth=NEO4J_AUTH,
            max_connection_pool_size=50,
            connection_timeout=30.0,
            keep_alive=True,
        )
    return _driver


async def get_session() -> AsyncSession:
    return get_driver().session(database=NEO4J_DATABASE)


async def run_query(cypher: str, parameters: dict | None = None) -> list[dict]:
    async with await get_session() as session:
        result = await session.run(cypher, parameters or {})
        return await result.data()


SCHEMA_CYPHER = [
    # ── Original Wallet constraints ──────────────────────────────
    "CREATE CONSTRAINT wallet_address_unique IF NOT EXISTS FOR (w:Wallet) REQUIRE w.address IS UNIQUE",
    "CREATE INDEX wallet_risk_score IF NOT EXISTS FOR (w:Wallet) ON (w.risk_score)",

    # ── New QSTE node constraints ────────────────────────────────
    "CREATE CONSTRAINT session_id_unique IF NOT EXISTS FOR (s:UserSession) REQUIRE s.session_id IS UNIQUE",
    "CREATE CONSTRAINT account_id_unique IF NOT EXISTS FOR (a:BankAccount) REQUIRE a.account_id IS UNIQUE",
    "CREATE CONSTRAINT ip_unique IF NOT EXISTS FOR (i:IPAddress) REQUIRE i.ip IS UNIQUE",
    "CREATE CONSTRAINT tx_id_unique IF NOT EXISTS FOR (t:Transaction) REQUIRE t.tx_id IS UNIQUE",

    # ── Indexes for fast lookups ─────────────────────────────────
    "CREATE INDEX net_event_type IF NOT EXISTS FOR (e:NetworkEvent) ON (e.event_type)",
    "CREATE INDEX net_event_severity IF NOT EXISTS FOR (e:NetworkEvent) ON (e.severity)",
    "CREATE INDEX tx_risk IF NOT EXISTS FOR (t:Transaction) ON (t.risk_score)",
    "CREATE INDEX session_risk IF NOT EXISTS FOR (s:UserSession) ON (s.risk_score)",
]


async def apply_schema():
    async with await get_session() as session:
        for stmt in SCHEMA_CYPHER:
            await session.run(stmt)
            logger.info("Schema applied: %s", stmt[:70])
    logger.info("✅ QSTE schema ready")
