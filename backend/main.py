"""
backend/main.py — Third Eye FastAPI Entry Point
"""

import hashlib
import hmac
import logging
import os
import random
import time
from contextlib import asynccontextmanager

from dotenv import load_dotenv
from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

load_dotenv()

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("Third Eye.main")

HMAC_SECRET = os.getenv("HMAC_SECRET_KEY", "").encode()
CORS_ORIGINS = os.getenv("API_CORS_ORIGINS", "http://localhost:5173").split(",")


@asynccontextmanager
async def lifespan(app: FastAPI):
    from database import get_driver
    logger.info("🛡️  Third Eye API starting up…")
    app.state.neo4j = get_driver()

    try:
        await app.state.neo4j.verify_connectivity()
        logger.info("✅ Neo4j connection verified")
        # Clean up previous demo exploits only if connected
        async with app.state.neo4j.session() as session:
            await session.run("MATCH (w:Wallet {injected: true}) DETACH DELETE w")
    except Exception as e:
        logger.warning(f"⚠️  Neo4j unavailable at startup (will retry on first request): {e}")

    yield
    logger.info("🔴  Third Eye API shutting down…")
    await app.state.neo4j.close()



app = FastAPI(
    title="Third Eye API",
    description="On-Chain Immunity System — Backend Data & AI Layer",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    lifespan=lifespan,
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class HMACValidationMiddleware:
    """
    Validates X-Third Eye-Signature header on internal service routes (/internal/*).
    Signature format: HMAC-SHA256(secret, f"{method}:{path}:{timestamp}:{body_hex}")
    Header format:    "t=<unix_ts>,v1=<hex_signature>"
    Replay window:    300 seconds
    """

    INTERNAL_PREFIX = "/internal"
    REPLAY_WINDOW_S = 300

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope, receive)
        path = request.url.path

        if path.startswith(self.INTERNAL_PREFIX):
            error = await self._validate(request)
            if error:
                response = JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"detail": error},
                )
                await response(scope, receive, send)
                return

        await self.app(scope, receive, send)

    async def _validate(self, request: Request) -> str | None:
        header = request.headers.get("X-Third Eye-Signature", "")
        if not header:
            return "Missing X-Third Eye-Signature header"

        try:
            parts = dict(p.split("=", 1) for p in header.split(","))
            timestamp = int(parts["t"])
            provided_sig = parts["v1"]
        except (KeyError, ValueError):
            return "Malformed X-Third Eye-Signature header"

        # Replay attack prevention
        if abs(time.time() - timestamp) > self.REPLAY_WINDOW_S:
            return "Signature timestamp outside replay window"

        body = await request.body()
        payload = f"{request.method}:{request.url.path}:{timestamp}:{body.hex()}"
        expected_sig = hmac.new(HMAC_SECRET, payload.encode(), hashlib.sha256).hexdigest()

        if not hmac.compare_digest(expected_sig, provided_sig):
            return "Invalid HMAC signature"

        return None


app.add_middleware(HMACValidationMiddleware)


@app.get("/api/health", tags=["System"])
async def health_check():
    """Liveness probe for load balancers and CI pipelines."""
    return {"status": "ok", "service": "Third Eye-galaxy-api", "version": "1.0.0"}


@app.get("/api/graph/nodes", tags=["Graph"])
async def get_graph_nodes(limit: int = 200, request: Request = None):
    """Fetch wallet nodes and relationships for 3D graph."""
    driver = request.app.state.neo4j
    async with driver.session() as session:
        nodes_result = await session.run(
            """
            MATCH (w:Wallet)
            WITH w
            ORDER BY w.risk_score DESC
            LIMIT 40
            OPTIONAL MATCH (w)-[:SENT_TO]-(neighbor:Wallet)
            WITH collect(w) + collect(neighbor) AS raw_nodes
            UNWIND raw_nodes AS n
            WITH DISTINCT n
            WHERE n IS NOT NULL
            LIMIT $limit
            RETURN
                n.address    AS address,
                n.label      AS label,
                n.risk_score AS riskScore,
                n.flagged    AS flagged,
                n.tx_count   AS txCount,
                n.balance_eth AS balanceEth
            """,
            limit=limit,
        )
        nodes_data = await nodes_result.data()

        nodes = []
        addresses = []
        for row in nodes_data:
            addr = row["address"]
            if not addr:
                continue
            addresses.append(addr)
            nodes.append({
                "id":         addr,
                "address":    addr,
                "label":      row["label"]     or "unknown",
                "riskScore":  float(row["riskScore"] or 0.0),
                "flagged":    bool(row["flagged"]   or False),
                "txCount":    int(row["txCount"]    or 0),
                "balanceEth": float(row["balanceEth"] or 0.0),
            })

        if addresses:
            links_result = await session.run(
                """
                UNWIND $addresses AS addr
                MATCH (s:Wallet {address: addr})-[r:SENT_TO]->(t:Wallet)
                WHERE t.address IN $addresses
                RETURN
                    s.address  AS source,
                    t.address  AS target,
                    r.tx_hash  AS txHash,
                    r.value_eth AS valueEth
                """,
                addresses=addresses,
            )
            links_data = await links_result.data()
        else:
            links_data = []

    return {"nodes": nodes, "links": links_data}


class FlagWalletRequest(BaseModel):
    wallet_address: str
    risk_score: float


@app.post("/api/graph/flag", tags=["Graph"])
async def flag_wallet(body: FlagWalletRequest, request: Request = None):
    driver = request.app.state.neo4j
    async with driver.session() as session:
        result = await session.run(
            """
            MATCH (w:Wallet {address: $address})
            SET
                w.flagged       = true,
                w.risk_score    = $risk_score,
                w.last_analyzed = datetime()
            RETURN w.address AS address, w.risk_score AS risk_score, w.flagged AS flagged
            """,
            address=body.wallet_address,
            risk_score=body.risk_score,
        )
        row = await result.single()

    if not row:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": f"Wallet {body.wallet_address} not found in graph."},
        )

    return {
        "flagged":     row["flagged"],
        "address":     row["address"],
        "risk_score":  row["risk_score"],
        "status":      "updated",
    }


@app.get("/api/forensic/report/{wallet_address}", tags=["AI Forensics"])
async def get_forensic_report(wallet_address: str, request: Request = None):
    from agent.llm_engine import generate_forensic_report
    risk_score = 0.75
    label = "unknown"
    try:
        driver = request.app.state.neo4j
        async with driver.session() as session:
            result = await session.run(
                "MATCH (w:Wallet {address: $addr}) RETURN w.risk_score AS rs, w.label AS lbl LIMIT 1",
                addr=wallet_address,
            )
            row = await result.single()
            if row:
                risk_score = row["rs"] or 0.75
                label = row["lbl"] or "unknown"
    except Exception:
        pass

    report = await generate_forensic_report(
        wallet_address=wallet_address,
        risk_score=risk_score,
        label=label,
    )
    return report


@app.post("/api/simulate-exploit", tags=["Simulation"])
async def simulate_exploit(request: Request = None):
    import secrets
    import random
    from agent.llm_engine import generate_forensic_report
    from core.ml_engine import MLEngine

    attacker_address = "0x" + secrets.token_hex(20)
    tx_count = random.randint(120, 200)
    tx_history = []
    for i in range(tx_count):
        tx_history.append({
            "to": "0x" + secrets.token_hex(20)[:10] + "...",
            "value_eth": random.uniform(0.1, 50.0),
            "gas_used": 500_000 if i % 10 == 0 else 21_000,
        })

    ml = MLEngine()
    normal_features = [[5.0, 1.0, 2.0, 0.0, 0.0, 0.1, 0.0, 0.0, 0.0, 0.1] for _ in range(10)]
    ml._model.train(normal_features)
    ml_result = await ml.score(attacker_address, tx_history)
    
    dynamic_risk_score = min(0.99, ml_result.score + 0.40) 
    dynamic_risk_hints = ml_result.risk_hints

    driver = request.app.state.neo4j
    async with driver.session() as session:
        # Clear previous injected attackers

        await session.run("MATCH (w:Wallet {injected: true}) DETACH DELETE w")

        await session.run(
            """
            MERGE (w:Wallet {address: $address})
            SET w.label      = 'attacker',
                w.risk_score  = $risk_score,
                w.flagged     = true,
                w.tx_count    = $tx_count,
                w.balance_eth = $balance,
                w.injected    = true,
                w.last_seen   = datetime()
            """,
            address=attacker_address,
            risk_score=dynamic_risk_score,
            tx_count=tx_count,
            balance=round(sum(t["value_eth"] for t in tx_history) * 0.01, 4),
        )

        victims_result = await session.run(
            "MATCH (w:Wallet) WHERE w.address <> $addr RETURN w.address AS addr ORDER BY rand() LIMIT 3",
            addr=attacker_address,
        )
        victims = [r["addr"] async for r in victims_result]

        for victim in victims:
            tx_hash = "0x" + secrets.token_hex(32)
            await session.run(
                """
                MATCH (a:Wallet {address: $attacker})
                MATCH (v:Wallet {address: $victim})
                MERGE (a)-[r:SENT_TO {tx_hash: $tx_hash}]->(v)
                SET r.value_eth = $value, r.gas_used = $gas,
                    v.flagged = true,
                    v.risk_score = 0.88,
                    v.injected = true
                """,
                attacker=attacker_address,
                victim=victim,
                tx_hash=tx_hash,
                value=round(random.uniform(10, 100), 4),
                gas=random.randint(150_000, 500_000),
            )

    logger.warning("🚨 Exploit simulated — attacker wallet injected: %s", attacker_address)

    report = await generate_forensic_report(
        wallet_address=attacker_address,
        risk_score=dynamic_risk_score,
        label="attacker",
        risk_hints=dynamic_risk_hints,
    )

    return {
        "attacker_address": attacker_address,
        "ml_score": dynamic_risk_score,
        "victims": victims,
        "report": report,
    }


@app.get("/api/anomalies", tags=["Detection"])
async def list_anomalies(min_risk: float = 0.7, request: Request = None):
    driver = request.app.state.neo4j
    async with driver.session() as session:
        result = await session.run(
            """
            MATCH (w:Wallet)
            WHERE w.risk_score >= $min_risk
            RETURN
                w.address     AS address,
                w.label       AS label,
                w.risk_score  AS riskScore,
                w.flagged     AS flagged,
                w.tx_count    AS txCount,
                w.balance_eth AS balanceEth
            ORDER BY w.risk_score DESC
            LIMIT 100
            """,
            min_risk=min_risk,
        )
        rows = await result.data()

    anomalies = [
        {
            "address":    r["address"],
            "label":      r["label"]     or "unknown",
            "riskScore":  float(r["riskScore"] or 0.0),
            "flagged":    bool(r["flagged"]   or False),
            "txCount":    int(r["txCount"]    or 0),
            "balanceEth": float(r["balanceEth"] or 0.0),
        }
        for r in rows
    ]

    return {
        "anomalies":  anomalies,
        "count":      len(anomalies),
        "threshold":  min_risk,
    }


class ShieldRequest(BaseModel):
    wallet_address: str
    risk_score: float
    reason: str = "Automated detection by Third Eye"


@app.post("/api/shield/blacklist", tags=["Shield"])
async def shield_blacklist(body: ShieldRequest):
    """Backend-signed blacklist call using OPERATOR_PRIVATE_KEY."""
    import asyncio
    import httpx
    from eth_account import Account
    from eth_abi import encode as abi_encode

    rpc_url = os.getenv("WEB3_RPC_URL", "https://sepolia.base.org")
    priv_key = os.getenv("OPERATOR_PRIVATE_KEY")
    contract_addr = os.getenv("GUARDIAN_CONTRACT_ADDRESS", "0xd9145CCE52D386f254917e481eB44e9943F39138")

    if not priv_key:
        return JSONResponse(status_code=503, content={"detail": "OPERATOR_PRIVATE_KEY not set"})

    try:
        from eth_utils import keccak
        fn_sig = b"blacklistWallet(address,uint256,string)"
        selector = keccak(fn_sig)[:4]
        risk_uint = int(body.risk_score * 1000)
        encoded_args = abi_encode(["address", "uint256", "string"], [body.wallet_address, risk_uint, body.reason])
        calldata = "0x" + selector.hex() + encoded_args.hex()

        account = Account.from_key(priv_key)

        async with httpx.AsyncClient(timeout=30) as client:
            async def rpc(method, params):
                r = await client.post(rpc_url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                res = r.json()
                if "error" in res:
                    raise Exception(f"RPC Error ({method}): {res['error'].get('message', 'Unknown error')}")
                return res

            res_nonce = await rpc("eth_getTransactionCount", [account.address, "latest"])
            nonce = int(res_nonce["result"], 16)
            
            res_gas = await rpc("eth_gasPrice", [])
            gas_price = int(res_gas["result"], 16)
            
            res_chain = await rpc("eth_chainId", [])
            chain_id = int(res_chain["result"], 16)

            tx = {
                "nonce":    nonce,
                "gasPrice": gas_price,
                "gas":      200000,
                "to":       contract_addr,
                "value":    0,
                "data":     calldata,
                "chainId":  chain_id,
            }
            signed = account.sign_transaction(tx)
            raw_tx_hex = signed.rawTransaction.hex()
            if not raw_tx_hex.startswith("0x"):
                raw_tx_hex = "0x" + raw_tx_hex
            
            send_res = await rpc("eth_sendRawTransaction", [raw_tx_hex])
            tx_hash = send_res["result"]

            block_number = None
            for _ in range(30):
                await asyncio.sleep(2)
                res_receipt = await rpc("eth_getTransactionReceipt", [tx_hash])
                receipt = res_receipt.get("result")
                if receipt:
                    block_number = int(receipt["blockNumber"], 16)
                    if int(receipt.get("status", "0x0"), 16) == 0:
                        raise Exception("Transaction reverted on-chain (check operator role)")
                    break

        logger.info(f"Shield confirmed for {body.wallet_address}: tx={tx_hash}, block={block_number}")
        return {
            "status":         "blacklisted",
            "wallet_address": body.wallet_address,
            "tx_hash":        tx_hash,
            "block_number":   block_number,
            "risk_score":     body.risk_score,
        }
    except Exception as exc:
        err_msg = str(exc)
        if "replacement transaction underpriced" in err_msg or "nonce too low" in err_msg:
            logger.warning(f"Duplicate shield request for {body.wallet_address} ignored (already pending).")
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={"detail": "A shield request is already pending. Please wait for it to confirm."},
            )
            
        logger.error(f"Shield blacklist failed: {exc}", exc_info=True)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": str(exc)},
        )


# ═══════════════════════════════════════════════════════════════════════════
#  QSTE — Banking SOC & Quantum Shield Endpoints
# ═══════════════════════════════════════════════════════════════════════════

@app.get("/api/graph/correlation", tags=["QSTE"])
async def get_correlation_graph(limit: int = 100, request: Request = None):
    """Return the correlated NetworkEvent → UserSession → Transaction graph."""
    driver = request.app.state.neo4j
    async with driver.session() as s:
        nodes_r = await s.run("""
            MATCH (ses:UserSession)
            WITH ses ORDER BY ses.risk_score DESC LIMIT $limit
            OPTIONAL MATCH (ses)-[:TRIGGERED]->(e:NetworkEvent)-[:ORIGINATED_FROM]->(ip:IPAddress)
            OPTIONAL MATCH (a:BankAccount)-[:OWNS]->(ses)
            OPTIONAL MATCH (ses)-[:INITIATED]->(tx:Transaction)
            RETURN ses, e, ip, a, tx
        """, limit=limit)
        rows = await nodes_r.data()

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

        sid = ses.get("session_id")
        if not sid:
            continue

        add_node(sid, "session", sid[:12], ses.get("risk_score", 0),
                 {"killChainStage": ses.get("kill_chain_stage", 0),
                  "quantumFlag": ses.get("quantum_flag", False),
                  "attackType": ses.get("attack_type", "unknown")})

        eid = e.get("event_id")
        if eid:
            add_node(eid, "network_event", e.get("event_type", "event"),
                     0.6 if e.get("severity") == "CRITICAL" else 0.3,
                     {"severity": e.get("severity"), "sourceIp": e.get("source_ip")})
            links.append({"source": sid, "target": eid, "type": "TRIGGERED"})

        pip = ip.get("ip")
        if pip:
            add_node(pip, "ip", pip, float(ip.get("threat_intel_score", 0)),
                     {"isTor": ip.get("is_tor", False), "country": ip.get("country")})
            if eid:
                links.append({"source": eid, "target": pip, "type": "ORIGINATED_FROM"})

        acc = a.get("account_id")
        if acc:
            add_node(acc, "account", acc, 0.2,
                     {"accountType": a.get("account_type"), "isMule": a.get("is_mule", False)})
            links.append({"source": acc, "target": sid, "type": "OWNS"})

        txid = tx.get("tx_id")
        if txid:
            add_node(txid, "transaction", f"₹{tx.get('amount', 0):,.0f}",
                     float(tx.get("risk_score", 0)),
                     {"amount": tx.get("amount"), "channel": tx.get("channel")})
            links.append({"source": sid, "target": txid, "type": "INITIATED"})

    return {"nodes": nodes, "links": links}


@app.get("/api/telemetry/live-feed", tags=["QSTE"])
async def live_feed(request: Request = None):
    """SSE stream — emits the 20 most recent NetworkEvents every 5 seconds."""
    from sse_starlette.sse import EventSourceResponse
    import asyncio, json as _json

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
                               i.country AS country, i.threat_intel_flag AS flagged
                        ORDER BY e.timestamp DESC LIMIT 20
                    """)
                    events = await r.data()
                yield {"data": _json.dumps(events)}
            except Exception:
                yield {"data": "[]"}
            await asyncio.sleep(5)

    return EventSourceResponse(generator())


@app.get("/api/forensic/session/{session_id}", tags=["QSTE"])
async def get_session_forensic(session_id: str, request: Request = None):
    """Run forensic analysis on a specific UserSession node."""
    from core.ml_engine import MLEngine, composite_risk_score
    from core.psi_engine import match_network_session
    from agent.forensic_agent import ForensicAgent
    from database import run_query

    driver = request.app.state.neo4j
    ml     = MLEngine()
    agent  = ForensicAgent()

    graph_feats = await ml.extract_graph_features(session_id, driver)
    kill_chain  = await ml.detect_kill_chain(session_id, driver)
    sig_matches = match_network_session(session_id, graph_feats, kill_chain.stage_reached)

    risk_score = composite_risk_score(
        malicious_ip=graph_feats.get("malicious_ip_count", 0),
        auth_velocity=graph_feats.get("failed_auth_velocity", 0),
        latency=graph_feats.get("session_to_tx_latency", 0),
        path_degree=graph_feats.get("path_degree", 0),
        geo_hop=graph_feats.get("geo_hop_count", 0),
        tor_flag=graph_feats.get("tor_vpn_flag", 0),
    )

    rows = await run_query(
        "MATCH (a:BankAccount)-[:OWNS]->(s:UserSession {session_id: $sid}) "
        "RETURN a.account_id AS acc, a.account_type AS atype, a.kyc_tier AS tier LIMIT 1",
        {"sid": session_id},
    )
    acc_row = rows[0] if rows else {}
    account_id = acc_row.get("acc", "UNKNOWN")

    report = await agent.analyze_session(
        session_id=session_id, account_id=account_id,
        risk_score=risk_score, kill_chain_stage=kill_chain.stage_reached,
        risk_hints=kill_chain.stage_signals, signature_matches=sig_matches,
        quantum_flag=kill_chain.quantum_flag,
        account_type=acc_row.get("atype", "savings"),
        kyc_tier=int(acc_row.get("tier") or 2),
    )
    return {**report.to_dict(), "graph_features": graph_feats, "kill_chain": kill_chain.__dict__}


class ZKProofRequest(BaseModel):
    session_id: str
    risk_score: float
    malicious_ips: float = 0.0
    auth_failures: float = 0.0
    geo_hops: float = 0.0
    quantum_flag: bool = False
    threshold: float = 0.65


@app.post("/api/zk/generate-proof", tags=["QSTE"])
async def generate_zk_proof(body: ZKProofRequest):
    """Generate a Groth16 ZK proof for a session's risk signals."""
    from agent.zk_service import zk_service
    zk_input = zk_service.build_input(
        risk_score=body.risk_score,
        malicious_ips=body.malicious_ips,
        auth_failures=body.auth_failures,
        geo_hops=body.geo_hops,
        quantum_flag=body.quantum_flag,
        threshold=body.threshold,
    )
    result = zk_service.generate_proof(zk_input)
    return {"session_id": body.session_id, "input": zk_input, **result}


@app.post("/api/simulate-hndl-attack", tags=["QSTE"])
async def simulate_hndl(request: Request = None):
    """Simulate a Harvest-Now-Decrypt-Later attack chain for demo."""
    import secrets, random as _random
    from agent.zk_service import zk_service

    sid = f"SES-HNDL-DEMO-{secrets.token_hex(4).upper()}"
    acc = "ACC-1005"
    driver = request.app.state.neo4j

    async with driver.session() as s:
        # Inject TLS scan events
        for i in range(4):
            await s.run("""
                MERGE (e:NetworkEvent {event_id: $eid})
                SET e.event_type='tls_scan', e.severity='HIGH',
                    e.timestamp=datetime(), e.source_ip='185.220.101.47',
                    e.session_id=$sid, e.seeded=true
                WITH e MATCH (i:IPAddress {ip:'185.220.101.47'}) MERGE (e)-[:ORIGINATED_FROM]->(i)
            """, eid=f"{sid}-EVT-{i}", sid=sid)

        await s.run("""
            MERGE (ses:UserSession {session_id: $sid})
            SET ses.account_id=$acc, ses.source_ip='185.220.101.47',
                ses.risk_score=0.93, ses.kill_chain_stage=4,
                ses.attack_type='hndl', ses.quantum_flag=true,
                ses.timestamp=datetime(), ses.seeded=true
            WITH ses MATCH (a:BankAccount {account_id:$acc}) MERGE (a)-[:OWNS]->(ses)
            WITH ses MATCH (e:NetworkEvent {session_id:$sid}) MERGE (ses)-[:TRIGGERED]->(e)
        """, sid=sid, acc=acc)

        tx_id = f"TX-HNDL-DEMO-{secrets.token_hex(4)}"
        await s.run("""
            MERGE (tx:Transaction {tx_id:$txid})
            SET tx.amount=2500000, tx.currency='INR', tx.channel='swift',
                tx.timestamp=datetime(), tx.risk_score=0.95,
                tx.session_id=$sid, tx.seeded=true
            WITH tx MATCH (ses:UserSession {session_id:$sid}) MERGE (ses)-[:INITIATED]->(tx)
            WITH tx MATCH (src:BankAccount {account_id:$src}) MATCH (dst:BankAccount {account_id:$dst})
            MERGE (tx)-[:FROM_ACCOUNT]->(src) MERGE (tx)-[:TO_ACCOUNT]->(dst)
        """, txid=tx_id, sid=sid, src=acc, dst="ACC-1017")

    # Generate ZK proof
    zk_input = zk_service.build_input(
        risk_score=0.93, malicious_ips=0.9, auth_failures=0.0,
        geo_hops=0.0, quantum_flag=True, threshold=0.65,
    )
    proof = zk_service.generate_proof(zk_input)

    return {
        "session_id": sid,
        "attack_type": "harvest_now_decrypt_later",
        "risk_score": 0.93,
        "quantum_flag": True,
        "zk_proof": proof,
        "message": "HNDL attack chain injected. ZK proof generated. Submit on-chain to flag session.",
    }

