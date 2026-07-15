"""
scripts/seed_telemetry.py — QSTE v2 Synthetic Telemetry Seed
Generates 3 attack chain types + 40 clean baselines for Isolation Forest training.
No blockchain/ZK. HNDL = cipher probe telemetry only.

Run: python scripts/seed_telemetry.py
"""

import asyncio, random, sys, uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "backend"))
from database import get_driver, apply_schema

random.seed(42)
NOW = datetime.now(timezone.utc)

# ── Threat IP pool ────────────────────────────────────────────────────────
THREAT_IPS = [
    {"ip": "185.220.101.47", "country": "RU", "asn": "AS60729", "threat_intel_score": 0.95, "threat_intel_flag": True,  "is_known_apt": True},
    {"ip": "45.142.212.100", "country": "CN", "asn": "AS7497",  "threat_intel_score": 0.88, "threat_intel_flag": True,  "is_known_apt": True},
    {"ip": "193.32.162.55",  "country": "IR", "asn": "AS48159", "threat_intel_score": 0.82, "threat_intel_flag": True,  "is_known_apt": False},
    {"ip": "104.21.14.200",  "country": "US", "asn": "AS13335", "threat_intel_score": 0.75, "threat_intel_flag": True,  "is_known_apt": False},
]
CLEAN_IPS = [
    {"ip": f"10.0.{i}.{j}", "country": "IN", "asn": "AS55836", "threat_intel_score": 0.04, "threat_intel_flag": False, "is_known_apt": False}
    for i, j in [(1,10),(1,11),(2,5),(2,6),(3,8)]
]

# Legacy ciphers (HNDL targets) vs secure
LEGACY_CIPHERS = ["RSA-2048", "AES-128-CBC", "DES-3", "TLS/1.0-RSA"]
SECURE_CIPHERS = ["ML-KEM-768", "AES-256-GCM", "ChaCha20-Poly1305", "TLS/1.3-X25519"]

CHANNELS  = ["netbanking", "upi", "swift", "neft", "rtgs"]
ACC_TYPES = ["savings", "current", "salary"]


async def seed(driver):
    async with driver.session() as s:
        # Wipe previous seed
        await s.run("MATCH (n) WHERE n.seeded = true DETACH DELETE n")
        print("  ↳ Cleared previous seed data")

        # ── Shared: IPAddress nodes ───────────────────────────────────────
        for ip in THREAT_IPS + CLEAN_IPS:
            await s.run("""
                MERGE (i:IPAddress {ip: $ip})
                SET i.country=$country, i.asn=$asn,
                    i.threat_intel_score=$ts, i.threat_intel_flag=$tf,
                    i.is_known_apt=$apt, i.seeded=true
            """, **ip)

        # ── Shared: BankAccount nodes (20 accounts, last 3 are mules) ────
        accounts = [f"ACC-{1000+i}" for i in range(20)]
        for i, acc in enumerate(accounts):
            await s.run("""
                MERGE (a:BankAccount {account_id: $acc})
                SET a.account_type=$atype, a.kyc_tier=$tier,
                    a.risk_band=$band, a.is_mule=$mule,
                    a.avg_tx_amount=$avg, a.seeded=true
            """, acc=acc,
                atype=random.choice(ACC_TYPES),
                tier=random.randint(1, 3),
                band="high" if i >= 17 else random.choice(["low","medium"]),
                mule=(i >= 17),
                avg=round(random.uniform(500, 50000), 2))

        # ════════════════════════════════════════════════════════════════
        # ATTACK CHAIN 1 — Credential Stuffing (×5)
        # SSH brute-force → session → high-value transfer → mule
        # ════════════════════════════════════════════════════════════════
        print("  ↳ Seeding Attack Chain 1: Credential Stuffing ×5")
        for idx in range(5):
            tip  = random.choice(THREAT_IPS)
            acc  = accounts[idx]
            sid  = f"SES-CSTUFF-{idx:02d}"
            t0   = NOW - timedelta(hours=random.randint(1, 48))

            # 8 SSH fails
            for j in range(8):
                eid = f"EVT-CF-{idx}-{j}"
                await s.run("""
                    MERGE (e:NetworkEvent {event_id: $eid})
                    SET e.event_type='ssh_fail', e.severity='HIGH',
                        e.timestamp=$ts, e.source_ip=$ip,
                        e.destination_ip='10.0.0.1',
                        e.session_id=$sid, e.cipher_suite='RSA-2048',
                        e.protocol='SSH', e.is_legacy_cipher=true, e.seeded=true
                    WITH e MATCH (i:IPAddress {ip:$ip}) MERGE (e)-[:ORIGINATED_FROM]->(i)
                """, eid=eid, ts=(t0+timedelta(seconds=j*8)).isoformat(),
                    ip=tip["ip"], sid=sid)

            # 1 SSH success
            await s.run("""
                MERGE (e:NetworkEvent {event_id: $eid})
                SET e.event_type='ssh_success', e.severity='CRITICAL',
                    e.timestamp=$ts, e.source_ip=$ip, e.session_id=$sid,
                    e.cipher_suite='AES-128-CBC', e.protocol='SSH',
                    e.is_legacy_cipher=true, e.seeded=true
                WITH e MATCH (i:IPAddress {ip:$ip}) MERGE (e)-[:ORIGINATED_FROM]->(i)
            """, eid=f"EVT-CF-OK-{idx}",
                ts=(t0+timedelta(seconds=70)).isoformat(), ip=tip["ip"], sid=sid)

            # UserSession
            await s.run("""
                MERGE (ses:UserSession {session_id:$sid})
                SET ses.account_id=$acc, ses.source_ip=$ip,
                    ses.login_channel='netbanking', ses.auth_method='password',
                    ses.timestamp=$ts, ses.risk_score=0.87,
                    ses.kill_chain_stage=3, ses.attack_type='credential_stuffing',
                    ses.hndl_flag=false, ses.encryption_suite='AES-128-CBC',
                    ses.off_hours=false, ses.seeded=true
                WITH ses
                MATCH (a:BankAccount {account_id:$acc}) MERGE (a)-[:OWNS]->(ses)
                WITH ses
                MATCH (e:NetworkEvent {session_id:$sid}) MERGE (ses)-[:TRIGGERED]->(e)
            """, sid=sid, acc=acc, ip=tip["ip"],
                ts=(t0+timedelta(seconds=75)).isoformat())

            # Transaction → mule
            mule = accounts[random.randint(17, 19)]
            txid = f"TX-CF-{idx}"
            await s.run("""
                MERGE (tx:Transaction {tx_id:$txid})
                SET tx.amount=$amt, tx.currency='INR', tx.channel='netbanking',
                    tx.timestamp=$ts, tx.risk_score=0.89,
                    tx.session_id=$sid, tx.is_flagged=true, tx.seeded=true
                WITH tx
                MATCH (ses:UserSession {session_id:$sid}) MERGE (ses)-[:INITIATED]->(tx)
                WITH tx
                MATCH (src:BankAccount {account_id:$src})
                MATCH (dst:BankAccount {account_id:$dst})
                MERGE (tx)-[:FROM_ACCOUNT]->(src)
                MERGE (tx)-[:TO_ACCOUNT]->(dst)
            """, txid=txid, amt=round(random.uniform(50000,500000),2),
                ts=(t0+timedelta(minutes=3)).isoformat(),
                sid=sid, src=acc, dst=mule)

        # ════════════════════════════════════════════════════════════════
        # ATTACK CHAIN 2 — HNDL Reconnaissance (×3)
        # CipherProbe events targeting legacy RSA-2048 → dormancy → session → transfer
        # ════════════════════════════════════════════════════════════════
        print("  ↳ Seeding Attack Chain 2: HNDL Recon ×3")
        for idx in range(3):
            tip  = random.choice(THREAT_IPS)
            acc  = accounts[5 + idx]
            sid  = f"SES-HNDL-{idx:02d}"
            t0   = NOW - timedelta(days=random.randint(10, 30))  # long dormancy

            # 4 CipherProbe events
            for j in range(4):
                pid = f"CP-{idx}-{j}"
                await s.run("""
                    MERGE (cp:CipherProbe {probe_id:$pid})
                    SET cp.source_ip=$sip, cp.target_ip='10.0.0.5',
                        cp.cipher_targeted='RSA-2048',
                        cp.probe_timestamp=$ts,
                        cp.session_id=$sid, cp.seeded=true
                    WITH cp MATCH (i:IPAddress {ip:$sip})
                    MERGE (i)-[:PROBED_CIPHER]->(cp)
                """, pid=pid, sip=tip["ip"],
                    ts=(t0+timedelta(seconds=j*30)).isoformat(), sid=sid)

            # TLS scan NetworkEvent (reconnaissance step)
            for j in range(3):
                await s.run("""
                    MERGE (e:NetworkEvent {event_id:$eid})
                    SET e.event_type='tls_scan', e.severity='HIGH',
                        e.timestamp=$ts, e.source_ip=$ip,
                        e.session_id=$sid, e.cipher_suite='RSA-2048',
                        e.protocol='TLS/1.2', e.is_legacy_cipher=true, e.seeded=true
                    WITH e MATCH (i:IPAddress {ip:$ip}) MERGE (e)-[:ORIGINATED_FROM]->(i)
                """, eid=f"EVT-HNDL-{idx}-{j}",
                    ts=(t0+timedelta(minutes=j*2)).isoformat(),
                    ip=tip["ip"], sid=sid)

            # Session (long after probes — dormancy = harvest-then-act)
            await s.run("""
                MERGE (ses:UserSession {session_id:$sid})
                SET ses.account_id=$acc, ses.source_ip=$ip,
                    ses.login_channel='api', ses.auth_method='password',
                    ses.timestamp=$ts, ses.risk_score=0.93,
                    ses.kill_chain_stage=4, ses.attack_type='hndl',
                    ses.hndl_flag=true, ses.encryption_suite='RSA-2048',
                    ses.off_hours=true, ses.seeded=true
                WITH ses
                MATCH (a:BankAccount {account_id:$acc}) MERGE (a)-[:OWNS]->(ses)
                WITH ses
                MATCH (e:NetworkEvent {session_id:$sid}) MERGE (ses)-[:TRIGGERED]->(e)
            """, sid=sid, acc=acc, ip=tip["ip"], ts=NOW.isoformat())

            # Large transfer (decrypted credentials used)
            mule = accounts[random.randint(17, 19)]
            await s.run("""
                MERGE (tx:Transaction {tx_id:$txid})
                SET tx.amount=$amt, tx.currency='INR', tx.channel='swift',
                    tx.timestamp=$ts, tx.risk_score=0.95,
                    tx.session_id=$sid, tx.is_flagged=true, tx.seeded=true
                WITH tx
                MATCH (ses:UserSession {session_id:$sid}) MERGE (ses)-[:INITIATED]->(tx)
                WITH tx
                MATCH (src:BankAccount {account_id:$src})
                MATCH (dst:BankAccount {account_id:$dst})
                MERGE (tx)-[:FROM_ACCOUNT]->(src)
                MERGE (tx)-[:TO_ACCOUNT]->(dst)
            """, txid=f"TX-HNDL-{idx}",
                amt=round(random.uniform(500000, 5000000), 2),
                ts=NOW.isoformat(), sid=sid, src=acc, dst=mule)

        # ════════════════════════════════════════════════════════════════
        # ATTACK CHAIN 3 — Insider / Off-Hours (×3)
        # Internal IP → geo anomaly → off-hours → micro-transfers × 3
        # ════════════════════════════════════════════════════════════════
        print("  ↳ Seeding Attack Chain 3: Insider / Off-Hours ×3")
        for idx in range(3):
            cip  = random.choice(CLEAN_IPS)
            acc  = accounts[10 + idx]
            sid  = f"SES-INSIDER-{idx:02d}"
            t0   = NOW.replace(hour=2, minute=30, second=0, microsecond=0)

            # Geo anomaly event
            await s.run("""
                MERGE (e:NetworkEvent {event_id:$eid})
                SET e.event_type='port_scan', e.severity='MEDIUM',
                    e.timestamp=$ts, e.source_ip=$ip,
                    e.session_id=$sid, e.protocol='TCP',
                    e.is_legacy_cipher=false, e.seeded=true
                WITH e MATCH (i:IPAddress {ip:$ip}) MERGE (e)-[:ORIGINATED_FROM]->(i)
            """, eid=f"EVT-INSIDER-{idx}",
                ts=t0.isoformat(), ip=cip["ip"], sid=sid)

            await s.run("""
                MERGE (ses:UserSession {session_id:$sid})
                SET ses.account_id=$acc, ses.source_ip=$ip,
                    ses.login_channel='web', ses.auth_method='otp',
                    ses.timestamp=$ts, ses.risk_score=0.72,
                    ses.kill_chain_stage=2, ses.attack_type='insider_threat',
                    ses.hndl_flag=false, ses.encryption_suite='AES-256-GCM',
                    ses.off_hours=true, ses.seeded=true
                WITH ses
                MATCH (a:BankAccount {account_id:$acc}) MERGE (a)-[:OWNS]->(ses)
                WITH ses
                MATCH (e:NetworkEvent {session_id:$sid}) MERGE (ses)-[:TRIGGERED]->(e)
            """, sid=sid, acc=acc, ip=cip["ip"], ts=t0.isoformat())

            # 3 micro-transfers
            for k in range(3):
                mule = accounts[17 + (k % 3)]
                await s.run("""
                    MERGE (tx:Transaction {tx_id:$txid})
                    SET tx.amount=$amt, tx.currency='INR', tx.channel='upi',
                        tx.timestamp=$ts, tx.risk_score=0.74,
                        tx.session_id=$sid, tx.is_flagged=true, tx.seeded=true
                    WITH tx
                    MATCH (ses:UserSession {session_id:$sid}) MERGE (ses)-[:INITIATED]->(tx)
                    WITH tx
                    MATCH (src:BankAccount {account_id:$src})
                    MATCH (dst:BankAccount {account_id:$dst})
                    MERGE (tx)-[:FROM_ACCOUNT]->(src)
                    MERGE (tx)-[:TO_ACCOUNT]->(dst)
                """, txid=f"TX-INSIDER-{idx}-{k}",
                    amt=round(random.uniform(9000, 49999), 2),
                    ts=(t0+timedelta(minutes=k*5)).isoformat(),
                    sid=sid, src=acc, dst=mule)

        # ════════════════════════════════════════════════════════════════
        # BASELINE — 40 clean sessions for IF training
        # ════════════════════════════════════════════════════════════════
        print("  ↳ Seeding 40 clean baseline sessions for IF training")
        for idx in range(40):
            cip  = random.choice(CLEAN_IPS)
            acc  = accounts[random.randint(0, 14)]
            sid  = f"SES-CLEAN-{idx:03d}"
            t0   = NOW - timedelta(hours=random.randint(1, 168))
            cipher = random.choice(SECURE_CIPHERS)

            await s.run("""
                MERGE (e:NetworkEvent {event_id:$eid})
                SET e.event_type='ssh_success', e.severity='LOW',
                    e.timestamp=$ts, e.source_ip=$ip,
                    e.session_id=$sid, e.cipher_suite=$cipher,
                    e.protocol='SSH', e.is_legacy_cipher=false, e.seeded=true
                WITH e MATCH (i:IPAddress {ip:$ip}) MERGE (e)-[:ORIGINATED_FROM]->(i)
            """, eid=f"EVT-CLEAN-{idx}",
                ts=t0.isoformat(), ip=cip["ip"], sid=sid, cipher=cipher)

            await s.run("""
                MERGE (ses:UserSession {session_id:$sid})
                SET ses.account_id=$acc, ses.source_ip=$ip,
                    ses.login_channel=$ch, ses.auth_method='biometric',
                    ses.timestamp=$ts, ses.risk_score=0.05,
                    ses.kill_chain_stage=0, ses.attack_type=null,
                    ses.hndl_flag=false, ses.encryption_suite=$cipher,
                    ses.off_hours=false, ses.seeded=true
                WITH ses
                MATCH (a:BankAccount {account_id:$acc}) MERGE (a)-[:OWNS]->(ses)
                WITH ses
                MATCH (e:NetworkEvent {session_id:$sid}) MERGE (ses)-[:TRIGGERED]->(e)
            """, sid=sid, acc=acc, ip=cip["ip"],
                ts=t0.isoformat(), cipher=cipher,
                ch=random.choice(["web","mobile"]))

            # Normal transaction
            amount = round(random.gauss(acc_avg := random.uniform(1000, 30000), acc_avg * 0.2), 2)
            dst = accounts[random.randint(0, 14)]
            await s.run("""
                MERGE (tx:Transaction {tx_id:$txid})
                SET tx.amount=$amt, tx.currency='INR',
                    tx.channel=$ch, tx.timestamp=$ts,
                    tx.risk_score=0.05, tx.session_id=$sid,
                    tx.is_flagged=false, tx.seeded=true
                WITH tx
                MATCH (ses:UserSession {session_id:$sid}) MERGE (ses)-[:INITIATED]->(tx)
                WITH tx
                MATCH (src:BankAccount {account_id:$src})
                MATCH (dst:BankAccount {account_id:$dst})
                MERGE (tx)-[:FROM_ACCOUNT]->(src)
                MERGE (tx)-[:TO_ACCOUNT]->(dst)
            """, txid=f"TX-CLEAN-{idx}",
                amt=abs(amount), ch=random.choice(CHANNELS),
                ts=(t0+timedelta(minutes=random.randint(2,30))).isoformat(),
                sid=sid, src=acc, dst=dst)

    print("\n✅ Seed complete:")
    print("   Credential Stuffing attacks : 5")
    print("   HNDL Recon attacks          : 3")
    print("   Insider / Off-Hours attacks : 3")
    print("   Clean baseline sessions     : 40")
    print("   Total sessions seeded       : 51")


if __name__ == "__main__":
    async def main():
        driver = get_driver()
        await apply_schema()
        await seed(driver)
        await driver.close()
    asyncio.run(main())
