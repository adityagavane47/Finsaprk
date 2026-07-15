"""
backend/tasks.py — QSTE v2 Celery Task Queue
Banking SOC session analysis pipeline.
No blockchain/ZK/wallet tasks.
"""

import asyncio
import logging
import os

from celery import Celery

logger = logging.getLogger("qste.tasks")

BROKER_URL  = os.getenv("CELERY_BROKER_URL",  "redis://localhost:6379/0")
RESULT_URL  = os.getenv("CELERY_RESULT_BACKEND","redis://localhost:6379/1")

celery_app = Celery("qste", broker=BROKER_URL, backend=RESULT_URL)
celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    worker_prefetch_multiplier=1,
    beat_schedule={
        "sweep-sessions-every-60s": {
            "task": "tasks.sweep_sessions_task",
            "schedule": 60.0,
        },
        "hndl-sweep-every-300s": {
            "task": "tasks.hndl_sweep_task",
            "schedule": 300.0,
        },
    },
)

RISK_THRESHOLD_FORENSIC = 0.65


def run_async(coro):
    """Run an async coroutine synchronously inside a Celery worker."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


# ── Task: Analyze Banking Session ────────────────────────────────────────
@celery_app.task(
    bind=True, name="tasks.analyze_session_task",
    max_retries=3, default_retry_delay=15,
    soft_time_limit=90, time_limit=120,
)
def analyze_session_task(self, session_id: str):
    """
    Full 7-step forensic pipeline for a UserSession node.
    Publishes result to Redis channel 'soc:alerts'.
    """
    logger.info("analyze_session_task: %s", session_id)
    try:
        from database import get_driver
        from agent.forensic_agent import ForensicAgent

        driver = get_driver()
        agent  = ForensicAgent()
        report = run_async(agent.analyze_session(session_id, driver))
        result = report.to_dict()

        # Publish to Redis for SSE
        try:
            import redis as _redis, json as _json
            r = _redis.from_url(BROKER_URL)
            r.publish("soc:alerts", _json.dumps({
                "session_id":  result["session_id"],
                "risk_level":  result["risk_level"],
                "risk_score":  result["risk_score"],
                "hndl_flag":   result["hndl_flag"],
                "kill_chain_stage": result["kill_chain_stage"],
            }))
        except Exception:
            pass

        logger.info("analyze_session_task done: %s → %.3f %s",
                    session_id, result["risk_score"], result["risk_level"])
        return result

    except Exception as exc:
        logger.error("analyze_session_task failed [%s]: %s", session_id, exc, exc_info=True)
        raise self.retry(exc=exc)


# ── Task: Sweep unanalyzed sessions ──────────────────────────────────────
@celery_app.task(name="tasks.sweep_sessions_task")
def sweep_sessions_task():
    """Enqueue analyze_session_task for all stale/unanalyzed UserSession nodes."""
    from database import get_driver, run_query

    rows = run_async(run_query(
        "MATCH (s:UserSession) "
        "WHERE s.risk_score IS NULL "
        "   OR s.last_analyzed < datetime() - duration('PT5M') "
        "WITH s LIMIT 200 SET s.last_analyzed = datetime() "
        "RETURN s.session_id AS sid"
    ))
    count = 0
    for row in rows:
        if row.get("sid"):
            analyze_session_task.delay(row["sid"])
            count += 1
    logger.info("sweep_sessions_task: queued %d sessions", count)
    return {"queued": count}


# ── Task: HNDL cipher sweep ───────────────────────────────────────────────
@celery_app.task(name="tasks.hndl_sweep_task")
def hndl_sweep_task():
    """
    Find all sessions with legacy ciphers where hndl_flag IS NULL (not yet assessed).
    Run hndl_risk_assessment() inline and update Neo4j.
    """
    from database import get_driver, run_query
    from core.risk_engine import RiskEngine

    risk   = RiskEngine()
    driver = get_driver()

    rows = run_async(run_query(
        "MATCH (s:UserSession) "
        "WHERE s.encryption_suite IN ['RSA-2048','AES-128-CBC','DES-3','TLS/1.0-RSA'] "
        "  AND s.hndl_flag IS NULL "
        "WITH s LIMIT 100 RETURN s.session_id AS sid"
    ))

    count = 0
    for row in rows:
        sid = row.get("sid")
        if not sid:
            continue
        try:
            hndl = run_async(risk.hndl_risk_assessment(sid, driver))
            run_async(run_query(
                "MATCH (s:UserSession {session_id:$sid}) "
                "SET s.hndl_flag=$hf, s.last_analyzed=datetime()",
                {"sid": sid, "hf": hndl.is_hndl_risk},
            ))
            count += 1
            logger.debug("HNDL assessed [%s]: %s", sid, hndl.risk_level)
        except Exception as exc:
            logger.warning("HNDL sweep failed [%s]: %s", sid, exc)

    logger.info("hndl_sweep_task: assessed %d sessions", count)
    return {"hndl_assessed": count}
