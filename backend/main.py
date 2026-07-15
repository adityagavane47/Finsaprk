"""
backend/main.py — QSTE v2 FastAPI Application
Banking SOC + Fraud Intelligence API.
No blockchain/ZK/wallet endpoints.
"""

import json
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")
logger = logging.getLogger("qste.main")


# ── Lifespan ──────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    from database import get_driver, apply_schema
    driver = get_driver()
    await apply_schema()
    app.state.neo4j = driver
    logger.info("QSTE v2 startup complete")
    yield
    from database import close_driver
    await close_driver()
    logger.info("QSTE v2 shutdown complete")


app = FastAPI(
    title="Quantum-Safe Transactional Eye v2",
    description="Banking SOC ↔ Fraud Intelligence Correlation Platform",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("API_CORS_ORIGINS", "http://localhost:5173").split(","),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Health ────────────────────────────────────────────────────────────────
@app.get("/health", tags=["System"])
async def health():
    return {"status": "ok", "service": "QSTE-v2", "mode": "banking-soc"}


# ── Dashboard Summary ─────────────────────────────────────────────────────
@app.get("/api/dashboard/summary", tags=["Dashboard"])
async def dashboard_summary(request: Request):
    """Stats for the DashboardSummaryBar."""
    driver = request.app.state.neo4j
    async with driver.session() as s:
        r = await s.run("""
            MATCH (ses:UserSession)
            RETURN
              count(ses)                                        AS total_sessions,
              count(CASE WHEN ses.risk_score >= 0.85 THEN 1 END) AS critical_count,
              count(CASE WHEN ses.hndl_flag = true THEN 1 END)   AS hndl_risk_count,
              max(ses.kill_chain_stage)                          AS max_kill_chain
        """)
        row = await r.single()
        summary = {
            "total_sessions":  int(row["total_sessions"]  or 0),
            "critical_count":  int(row["critical_count"]  or 0),
            "hndl_risk_count": int(row["hndl_risk_count"] or 0),
            "kill_chain_max_stage": int(row["max_kill_chain"] or 0),
        }

        # Top 5 threat IPs
        r = await s.run("""
            MATCH (i:IPAddress {threat_intel_flag:true})
            RETURN i.ip AS ip, i.country AS country, i.threat_intel_score AS score
            ORDER BY i.threat_intel_score DESC LIMIT 5
        """)
        summary["top_threat_ips"] = await r.data()

    return summary


# ── Correlation Graph ─────────────────────────────────────────────────────
@app.get("/api/graph/correlation", tags=["SOC Graph"])
async def get_correlation_graph(limit: int = 100, request: Request = None):
    """Returns correlated NetworkEvent→Session→Transaction graph for frontend."""
    driver = request.app.state.neo4j
    async with driver.session() as s:
        r = await s.run("""
            MATCH (ses:UserSession)
            WITH ses ORDER BY ses.risk_score DESC LIMIT $limit
            OPTIONAL MATCH (ses)-[:TRIGGERED]->(e:NetworkEvent)-[:ORIGINATED_FROM]->(ip:IPAddress)
            OPTIONAL MATCH (a:BankAccount)-[:OWNS]->(ses)
            OPTIONAL MATCH (ses)-[:INITIATED]->(tx:Transaction)
            OPTIONAL MATCH (cp:CipherProbe {session_id: ses.session_id})
            RETURN ses, e, ip, a, tx, cp
        """, limit=limit)
        rows = await r.data()

    nodes, links, seen = [], [], set()

    def add_node(nid, ntype, label, risk, extra=None):
        if nid and nid not in seen:
            seen.add(nid)
            nodes.append({"id": nid, "type": ntype, "label": label,
                          "riskScore": risk, **(extra or {})})

    for row in rows:
        ses = row.get("ses") or {}
        e   = row.get("e")  or {}
        ip  = row.get("ip") or {}
        a   = row.get("a")  or {}
        tx  = row.get("tx") or {}
        cp  = row.get("cp") or {}

        sid = ses.get("session_id")
        if not sid:
            continue

        add_node(sid, "session", sid[:14], ses.get("risk_score") or 0, {
            "killChainStage": ses.get("kill_chain_stage", 0),
            "hndlFlag":       ses.get("hndl_flag", False),
            "attackType":     ses.get("attack_type") or "unknown",
            "encSuite":       ses.get("encryption_suite"),
        })

        eid = e.get("event_id")
        if eid:
            add_node(eid, "network_event", e.get("event_type", "event"),
                     0.6 if e.get("severity") == "CRITICAL" else 0.3, {
                         "severity": e.get("severity"),
                         "sourceIp": e.get("source_ip"),
                         "isLegacyCipher": e.get("is_legacy_cipher", False),
                     })
            links.append({"source": sid, "target": eid, "type": "TRIGGERED"})

        pip = ip.get("ip")
        if pip:
            add_node(pip, "ip", pip, float(ip.get("threat_intel_score") or 0), {
                "country": ip.get("country"),
                "isKnownApt": ip.get("is_known_apt", False),
                "threatFlag": ip.get("threat_intel_flag", False),
            })
            if eid:
                links.append({"source": eid, "target": pip, "type": "ORIGINATED_FROM"})

        acc = a.get("account_id")
        if acc:
            add_node(acc, "account", acc, 0.1, {
                "accountType": a.get("account_type"),
                "isMule":      a.get("is_mule", False),
            })
            links.append({"source": acc, "target": sid, "type": "OWNS"})

        txid = tx.get("tx_id")
        if txid:
            add_node(txid, "transaction", f"₹{tx.get('amount', 0):,.0f}",
                     float(tx.get("risk_score") or 0), {
                         "amount":  tx.get("amount"),
                         "channel": tx.get("channel"),
                         "flagged": tx.get("is_flagged", False),
                     })
            links.append({"source": sid, "target": txid, "type": "INITIATED"})

        cpid = cp.get("probe_id")
        if cpid:
            add_node(cpid, "cipher_probe", f"PROBE:{cp.get('cipher_targeted','?')}",
                     0.8, {
                         "cipherTargeted": cp.get("cipher_targeted"),
                         "sourceIp":       cp.get("source_ip"),
                     })
            links.append({"source": sid, "target": cpid, "type": "CIPHER_PROBED"})

    return {"nodes": nodes, "links": links}


# ── SSE Live Feed ─────────────────────────────────────────────────────────
@app.get("/api/telemetry/live-feed", tags=["SOC Telemetry"])
async def live_feed(request: Request):
    """SSE stream — 20 most recent NetworkEvents + CipherProbes every 5 s."""
    from sse_starlette.sse import EventSourceResponse
    import asyncio

    async def generator():
        driver = request.app.state.neo4j
        while True:
            try:
                async with driver.session() as s:
                    r = await s.run("""
                        MATCH (e:NetworkEvent)-[:ORIGINATED_FROM]->(i:IPAddress)
                        RETURN e.event_id AS id, e.event_type AS type,
                               e.severity AS severity, e.timestamp AS ts,
                               e.source_ip AS ip, e.session_id AS session_id,
                               e.cipher_suite AS cipher, e.is_legacy_cipher AS legacy,
                               i.country AS country, i.threat_intel_flag AS flagged
                        ORDER BY e.timestamp DESC LIMIT 20
                    """)
                    events = await r.data()
                    # Append any recent CipherProbe events
                    r2 = await s.run("""
                        MATCH (cp:CipherProbe)
                        RETURN cp.probe_id AS id,
                               'cipher_probe' AS type, 'HIGH' AS severity,
                               cp.probe_timestamp AS ts, cp.source_ip AS ip,
                               cp.session_id AS session_id,
                               cp.cipher_targeted AS cipher, true AS legacy,
                               null AS country, true AS flagged
                        ORDER BY cp.probe_timestamp DESC LIMIT 5
                    """)
                    probes = await r2.data()
                yield {"data": json.dumps(events + probes)}
            except Exception:
                yield {"data": "[]"}
            await asyncio.sleep(5)

    return EventSourceResponse(generator())


# ── Session Forensic Report ───────────────────────────────────────────────
@app.get("/api/forensic/session/{session_id}", tags=["Forensics"])
async def get_session_forensic(session_id: str, request: Request):
    """Run full 7-step forensic pipeline on a session and return the report."""
    from agent.forensic_agent import ForensicAgent
    driver = request.app.state.neo4j
    agent  = ForensicAgent()
    report = await agent.analyze_session(session_id, driver)
    return report.to_dict()


# ── Simulation: Credential Stuffing ──────────────────────────────────────
@app.post("/api/simulate/credential-stuffing", tags=["Simulation"])
async def simulate_credential_stuffing(request: Request):
    """Inject a synthetic credential-stuffing attack chain."""
    import secrets
    from datetime import datetime, timezone
    driver = request.app.state.neo4j
    sid = f"SES-SIM-CSTUFF-{secrets.token_hex(3).upper()}"
    acc = "ACC-1003"

    async with driver.session() as s:
        for j in range(9):
            await s.run("""
                MERGE (e:NetworkEvent {event_id:$eid})
                SET e.event_type=$etype, e.severity='HIGH',
                    e.timestamp=datetime(), e.source_ip='185.220.101.47',
                    e.session_id=$sid, e.cipher_suite='AES-128-CBC',
                    e.is_legacy_cipher=true, e.seeded=true
                WITH e MATCH (i:IPAddress {ip:'185.220.101.47'}) MERGE (e)-[:ORIGINATED_FROM]->(i)
            """, eid=f"{sid}-EVT-{j}", sid=sid,
                etype="ssh_success" if j == 8 else "ssh_fail")

        await s.run("""
            MERGE (ses:UserSession {session_id:$sid})
            SET ses.account_id=$acc, ses.source_ip='185.220.101.47',
                ses.login_channel='netbanking', ses.auth_method='password',
                ses.timestamp=datetime(), ses.risk_score=null,
                ses.kill_chain_stage=3, ses.attack_type='credential_stuffing',
                ses.hndl_flag=false, ses.encryption_suite='AES-128-CBC',
                ses.off_hours=false, ses.seeded=true
            WITH ses MATCH (a:BankAccount {account_id:$acc}) MERGE (a)-[:OWNS]->(ses)
            WITH ses MATCH (e:NetworkEvent {session_id:$sid}) MERGE (ses)-[:TRIGGERED]->(e)
        """, sid=sid, acc=acc)

        await s.run("""
            MERGE (tx:Transaction {tx_id:$txid})
            SET tx.amount=350000, tx.currency='INR', tx.channel='netbanking',
                tx.timestamp=datetime(), tx.risk_score=null,
                tx.session_id=$sid, tx.is_flagged=true, tx.seeded=true
            WITH tx MATCH (ses:UserSession {session_id:$sid}) MERGE (ses)-[:INITIATED]->(tx)
            WITH tx MATCH (src:BankAccount {account_id:$src})
                       MATCH (dst:BankAccount {account_id:$dst})
            MERGE (tx)-[:FROM_ACCOUNT]->(src) MERGE (tx)-[:TO_ACCOUNT]->(dst)
        """, txid=f"TX-SIM-CF-{secrets.token_hex(3)}", sid=sid,
            src=acc, dst="ACC-1017")

    return {"session_id": sid, "attack_type": "credential_stuffing",
            "message": "Attack injected. Trigger forensic analysis via GET /api/forensic/session/{session_id}"}


# ── Simulation: HNDL Reconnaissance ──────────────────────────────────────
@app.post("/api/simulate/hndl-recon", tags=["Simulation"])
async def simulate_hndl_recon(request: Request):
    """Inject a synthetic HNDL cipher-probe reconnaissance chain."""
    import secrets
    driver = request.app.state.neo4j
    sid = f"SES-SIM-HNDL-{secrets.token_hex(3).upper()}"
    acc = "ACC-1006"

    async with driver.session() as s:
        # 5 CipherProbe events
        for j in range(5):
            await s.run("""
                MERGE (cp:CipherProbe {probe_id:$pid})
                SET cp.source_ip='45.142.212.100', cp.target_ip='10.0.0.5',
                    cp.cipher_targeted='RSA-2048',
                    cp.probe_timestamp=datetime(), cp.session_id=$sid, cp.seeded=true
                WITH cp MATCH (i:IPAddress {ip:'45.142.212.100'}) MERGE (i)-[:PROBED_CIPHER]->(cp)
            """, pid=f"{sid}-CP-{j}", sid=sid)

            await s.run("""
                MERGE (e:NetworkEvent {event_id:$eid})
                SET e.event_type='tls_scan', e.severity='HIGH',
                    e.timestamp=datetime(), e.source_ip='45.142.212.100',
                    e.session_id=$sid, e.cipher_suite='RSA-2048',
                    e.protocol='TLS/1.2', e.is_legacy_cipher=true, e.seeded=true
                WITH e MATCH (i:IPAddress {ip:'45.142.212.100'}) MERGE (e)-[:ORIGINATED_FROM]->(i)
            """, eid=f"{sid}-EVT-{j}", sid=sid)

        await s.run("""
            MERGE (ses:UserSession {session_id:$sid})
            SET ses.account_id=$acc, ses.source_ip='45.142.212.100',
                ses.login_channel='api', ses.auth_method='password',
                ses.timestamp=datetime(), ses.risk_score=null,
                ses.kill_chain_stage=4, ses.attack_type='hndl',
                ses.hndl_flag=true, ses.encryption_suite='RSA-2048',
                ses.off_hours=true, ses.seeded=true
            WITH ses MATCH (a:BankAccount {account_id:$acc}) MERGE (a)-[:OWNS]->(ses)
            WITH ses MATCH (e:NetworkEvent {session_id:$sid}) MERGE (ses)-[:TRIGGERED]->(e)
        """, sid=sid, acc=acc)

        await s.run("""
            MERGE (tx:Transaction {tx_id:$txid})
            SET tx.amount=2800000, tx.currency='INR', tx.channel='swift',
                tx.timestamp=datetime(), tx.risk_score=null,
                tx.session_id=$sid, tx.is_flagged=true, tx.seeded=true
            WITH tx MATCH (ses:UserSession {session_id:$sid}) MERGE (ses)-[:INITIATED]->(tx)
            WITH tx MATCH (src:BankAccount {account_id:$src})
                       MATCH (dst:BankAccount {account_id:$dst})
            MERGE (tx)-[:FROM_ACCOUNT]->(src) MERGE (tx)-[:TO_ACCOUNT]->(dst)
        """, txid=f"TX-SIM-HNDL-{secrets.token_hex(3)}", sid=sid,
            src=acc, dst="ACC-1018")

    return {
        "session_id": sid,
        "attack_type": "hndl_reconnaissance",
        "cipher_targeted": "RSA-2048",
        "recommendation": "Migrate to NIST FIPS 203 ML-KEM-768",
        "message": "HNDL cipher-probe chain injected. Run GET /api/forensic/session/{session_id} to analyze.",
    }


# ── Model Training ────────────────────────────────────────────────────────
@app.post("/api/train-model", tags=["ML"])
async def train_model(request: Request):
    """Retrain Isolation Forest from all Neo4j session data."""
    from core.ml_engine import MLEngine
    driver = request.app.state.neo4j
    ml     = MLEngine()
    n      = await ml.train_on_seed_data(driver)
    return {"status": "trained", "sessions_used": n, "model": ml.MODEL_VERSION}
