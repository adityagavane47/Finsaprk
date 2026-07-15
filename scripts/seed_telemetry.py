"""
scripts/seed_telemetry.py — Synthetic SOC + Banking Graph Seed
Generates correlated NetworkEvent → UserSession → Transaction chains in Neo4j.
Run: python scripts/seed_telemetry.py
"""

import asyncio
import random
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "backend"))

from database import get_driver, apply_schema

# ── Config ───────────────────────────────────────────────────────
random.seed(42)
NOW = datetime.now(timezone.utc)

THREAT_IPS = [
    {"ip": "185.220.101.47", "country": "RU", "is_tor": True,  "threat_score": 0.95},
    {"ip": "45.142.212.100", "country": "CN", "is_tor": False, "threat_score": 0.88},
    {"ip": "193.32.162.55",  "country": "IR", "is_tor": False, "threat_score": 0.82},
    {"ip": "104.21.14.200",  "country": "US", "is_tor": True,  "threat_score": 0.76},
    {"ip": "91.108.4.10",    "country": "NL", "is_tor": False, "threat_score": 0.71},
]
CLEAN_IPS = [
    {"ip": f"10.0.{i}.{j}", "country": "IN", "is_tor": False, "threat_score": 0.05}
    for i, j in [(1, 10), (1, 11), (2, 5), (2, 6), (3, 8)]
]
ALL_IPS = THREAT_IPS + CLEAN_IPS

EVENT_TYPES = ["ssh_fail", "ssh_success", "port_scan", "tls_scan", "geo_anomaly", "brute_force"]
SEVERITIES  = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

ATTACK_CHAINS = [
    "credential_stuffing",   # Many SSH fails → success → transfer
    "hndl",                  # TLS scan → dormancy → transfer
    "insider_threat",        # Internal IP → off-hours → micro-transfers
]


async def seed(driver):
    async with driver.session() as s:
        # Clear previous seed
        await s.run("MATCH (n) WHERE n.seeded = true DETACH DELETE n")

        # ── IPAddress nodes ──────────────────────────────────────
        for ip in ALL_IPS:
            await s.run("""
                MERGE (i:IPAddress {ip: $ip})
                SET i.country = $country,
                    i.is_tor  = $is_tor,
                    i.threat_intel_score = $ts,
                    i.threat_intel_flag  = $flag,
                    i.seeded  = true
            """, ip=ip["ip"], country=ip["country"],
                is_tor=ip["is_tor"], ts=ip["threat_score"],
                flag=ip["threat_score"] > 0.6)

        # ── BankAccount nodes ────────────────────────────────────
        accounts = []
        for i in range(20):
            acc_id = f"ACC-{1000 + i}"
            is_mule = i >= 17
            accounts.append(acc_id)
            await s.run("""
                MERGE (a:BankAccount {account_id: $acc_id})
                SET a.account_type = $atype,
                    a.kyc_tier     = $tier,
                    a.risk_band    = $band,
                    a.is_mule      = $mule,
                    a.avg_tx_amount = $avg,
                    a.seeded       = true
            """, acc_id=acc_id,
                atype=random.choice(["savings", "current", "salary"]),
                tier=random.randint(1, 3),
                band="high" if is_mule else random.choice(["low", "medium"]),
                mule=is_mule,
                avg=round(random.uniform(500, 50000), 2))

        # ── Attack Chain 1: Credential Stuffing ─────────────────
        for chain_idx in range(5):
            threat_ip = random.choice(THREAT_IPS)
            victim_acc = accounts[chain_idx]
            session_id = f"SES-CSTUFF-{chain_idx}"
            t_base = NOW - timedelta(hours=random.randint(1, 48))

            # 8 SSH fails from threat IP
            for j in range(8):
                evt_id = f"EVT-CF-{chain_idx}-{j}"
                t = t_base + timedelta(seconds=j * 7)
                await s.run("""
                    MERGE (e:NetworkEvent {event_id: $eid})
                    SET e.event_type = 'ssh_fail', e.severity = 'HIGH',
                        e.timestamp  = $ts, e.source_ip = $ip,
                        e.session_id = $sid, e.seeded    = true
                    WITH e
                    MATCH (i:IPAddress {ip: $ip})
                    MERGE (e)-[:ORIGINATED_FROM]->(i)
                """, eid=evt_id, ts=t.isoformat(), ip=threat_ip["ip"], sid=session_id)

            # 1 SSH success
            await s.run("""
                MERGE (e:NetworkEvent {event_id: $eid})
                SET e.event_type = 'ssh_success', e.severity = 'CRITICAL',
                    e.timestamp  = $ts, e.source_ip = $ip,
                    e.session_id = $sid, e.seeded    = true
                WITH e
                MATCH (i:IPAddress {ip: $ip})
                MERGE (e)-[:ORIGINATED_FROM]->(i)
            """, eid=f"EVT-CF-SUCCESS-{chain_idx}",
                ts=(t_base + timedelta(seconds=60)).isoformat(),
                ip=threat_ip["ip"], sid=session_id)

            # UserSession
            await s.run("""
                MERGE (ses:UserSession {session_id: $sid})
                SET ses.account_id   = $acc,
                    ses.source_ip    = $ip,
                    ses.risk_score   = 0.87,
                    ses.kill_chain_stage = 3,
                    ses.attack_type  = 'credential_stuffing',
                    ses.quantum_flag = false,
                    ses.timestamp    = $ts,
                    ses.seeded       = true
                WITH ses
                MATCH (a:BankAccount {account_id: $acc})
                MERGE (a)-[:OWNS]->(ses)
            """, sid=session_id, acc=victim_acc,
                ip=threat_ip["ip"],
                ts=(t_base + timedelta(seconds=65)).isoformat())

            # Link network events to session
            await s.run("""
                MATCH (e:NetworkEvent {session_id: $sid})
                MATCH (ses:UserSession {session_id: $sid})
                MERGE (ses)-[:TRIGGERED]->(e)
            """, sid=session_id)

            # Transaction
            tx_id = f"TX-CF-{chain_idx}"
            mule_acc = accounts[random.randint(17, 19)]
            await s.run("""
                MERGE (tx:Transaction {tx_id: $txid})
                SET tx.amount      = $amt,
                    tx.currency    = 'INR',
                    tx.channel     = 'netbanking',
                    tx.timestamp   = $ts,
                    tx.risk_score  = 0.89,
                    tx.session_id  = $sid,
                    tx.seeded      = true
                WITH tx
                MATCH (ses:UserSession {session_id: $sid})
                MERGE (ses)-[:INITIATED]->(tx)
                WITH tx
                MATCH (src:BankAccount {account_id: $src})
                MATCH (dst:BankAccount {account_id: $dst})
                MERGE (tx)-[:FROM_ACCOUNT]->(src)
                MERGE (tx)-[:TO_ACCOUNT]->(dst)
            """, txid=tx_id,
                amt=round(random.uniform(50000, 500000), 2),
                ts=(t_base + timedelta(minutes=3)).isoformat(),
                sid=session_id, src=victim_acc, dst=mule_acc)

        # ── Attack Chain 2: HNDL (Harvest-Now-Decrypt-Later) ────
        for chain_idx in range(3):
            threat_ip = random.choice(THREAT_IPS)
            victim_acc = accounts[5 + chain_idx]
            session_id = f"SES-HNDL-{chain_idx}"
            t_base = NOW - timedelta(days=random.randint(10, 30))

            # TLS scan events
            for j in range(4):
                await s.run("""
                    MERGE (e:NetworkEvent {event_id: $eid})
                    SET e.event_type = 'tls_scan', e.severity = 'HIGH',
                        e.timestamp  = $ts, e.source_ip = $ip,
                        e.session_id = $sid, e.seeded    = true
                    WITH e
                    MATCH (i:IPAddress {ip: $ip})
                    MERGE (e)-[:ORIGINATED_FROM]->(i)
                """, eid=f"EVT-HNDL-{chain_idx}-{j}",
                    ts=(t_base + timedelta(seconds=j * 30)).isoformat(),
                    ip=threat_ip["ip"], sid=session_id)

            # Long dormancy → recent session
            await s.run("""
                MERGE (ses:UserSession {session_id: $sid})
                SET ses.account_id       = $acc,
                    ses.source_ip        = $ip,
                    ses.risk_score       = 0.91,
                    ses.kill_chain_stage = 4,
                    ses.attack_type      = 'hndl',
                    ses.quantum_flag     = true,
                    ses.timestamp        = $ts,
                    ses.seeded           = true
                WITH ses
                MATCH (a:BankAccount {account_id: $acc})
                MERGE (a)-[:OWNS]->(ses)
                WITH ses
                MATCH (e:NetworkEvent {session_id: $sid})
                MERGE (ses)-[:TRIGGERED]->(e)
            """, sid=session_id, acc=victim_acc,
                ip=threat_ip["ip"],
                ts=NOW.isoformat())

            await s.run("""
                MERGE (tx:Transaction {tx_id: $txid})
                SET tx.amount    = $amt, tx.currency  = 'INR',
                    tx.channel   = 'swift',  tx.timestamp = $ts,
                    tx.risk_score = 0.93, tx.session_id = $sid,
                    tx.seeded    = true
                WITH tx
                MATCH (ses:UserSession {session_id: $sid})
                MERGE (ses)-[:INITIATED]->(tx)
                WITH tx
                MATCH (src:BankAccount {account_id: $src})
                MATCH (dst:BankAccount {account_id: $dst})
                MERGE (tx)-[:FROM_ACCOUNT]->(src)
                MERGE (tx)-[:TO_ACCOUNT]->(dst)
            """, txid=f"TX-HNDL-{chain_idx}",
                amt=round(random.uniform(500000, 5000000), 2),
                ts=NOW.isoformat(),
                sid=session_id, src=victim_acc,
                dst=accounts[random.randint(17, 19)])

        # ── Attack Chain 3: Insider Threat ──────────────────────
        for chain_idx in range(3):
            clean_ip = random.choice(CLEAN_IPS)
            victim_acc = accounts[10 + chain_idx]
            session_id = f"SES-INSIDER-{chain_idx}"
            t_base = NOW.replace(hour=2, minute=30)  # off-hours

            await s.run("""
                MERGE (e:NetworkEvent {event_id: $eid})
                SET e.event_type = 'geo_anomaly', e.severity = 'MEDIUM',
                    e.timestamp  = $ts, e.source_ip = $ip,
                    e.session_id = $sid, e.seeded    = true
                WITH e
                MATCH (i:IPAddress {ip: $ip})
                MERGE (e)-[:ORIGINATED_FROM]->(i)
            """, eid=f"EVT-INSIDER-{chain_idx}",
                ts=t_base.isoformat(),
                ip=clean_ip["ip"], sid=session_id)

            await s.run("""
                MERGE (ses:UserSession {session_id: $sid})
                SET ses.account_id       = $acc,
                    ses.source_ip        = $ip,
                    ses.risk_score       = 0.72,
                    ses.kill_chain_stage = 2,
                    ses.attack_type      = 'insider_threat',
                    ses.quantum_flag     = false,
                    ses.off_hours        = true,
                    ses.timestamp        = $ts,
                    ses.seeded           = true
                WITH ses
                MATCH (a:BankAccount {account_id: $acc})
                MERGE (a)-[:OWNS]->(ses)
                WITH ses
                MATCH (e:NetworkEvent {session_id: $sid})
                MERGE (ses)-[:TRIGGERED]->(e)
            """, sid=session_id, acc=victim_acc,
                ip=clean_ip["ip"], ts=t_base.isoformat())

            # Micro-transfers to 3 mule accounts
            for k in range(3):
                await s.run("""
                    MERGE (tx:Transaction {tx_id: $txid})
                    SET tx.amount    = $amt, tx.currency   = 'INR',
                        tx.channel   = 'upi',  tx.timestamp  = $ts,
                        tx.risk_score = 0.74,  tx.session_id = $sid,
                        tx.seeded    = true
                    WITH tx
                    MATCH (ses:UserSession {session_id: $sid})
                    MERGE (ses)-[:INITIATED]->(tx)
                    WITH tx
                    MATCH (src:BankAccount {account_id: $src})
                    MATCH (dst:BankAccount {account_id: $dst})
                    MERGE (tx)-[:FROM_ACCOUNT]->(src)
                    MERGE (tx)-[:TO_ACCOUNT]->(dst)
                """, txid=f"TX-INSIDER-{chain_idx}-{k}",
                    amt=round(random.uniform(9000, 49999), 2),
                    ts=(t_base + timedelta(minutes=k * 5)).isoformat(),
                    sid=session_id, src=victim_acc,
                    dst=accounts[17 + (k % 3)])

    print("✅ Telemetry seed complete — chains: credential_stuffing×5, hndl×3, insider×3")


if __name__ == "__main__":
    async def main():
        driver = get_driver()
        await apply_schema()
        await seed(driver)
        await driver.close()
    asyncio.run(main())
