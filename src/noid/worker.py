"""Persisted alert processing and reconciliation in the simulator."""

import logging
from threading import Event
from time import monotonic

from sqlalchemy import exists, select

from .actions import containment_paused, reconcile_engine
from .connector import SimConnector
from .correlate import attach_observation
from .db import actions, audit, event_jobs, observations, session, utcnow
from .slack import SlackNotifier

logger = logging.getLogger(__name__)
MAX_JOB_ATTEMPTS = 3


def run_worker(engine, ingress_lock, policy, stop: Event,
               connector_factory=SimConnector, notifier: SlackNotifier | None = None) -> None:
    next_reconcile = 0.0
    while not stop.is_set():
        job = None
        try:
            if monotonic() >= next_reconcile:
                next_reconcile = monotonic() + 1
                with ingress_lock:
                    pending = actions.c.status == "pending"
                    if containment_paused() and connector_factory is SimConnector:
                        pending = pending & (actions.c.kind != "contain")
                    with engine.connect() as conn:
                        needs_reconcile = conn.scalar(select(exists().where(
                            pending | actions.c.status.in_(("applied", "reverting")) |
                            ((actions.c.status == "verified") & (actions.c.expires_at < utcnow()))
                        )))
                    if needs_reconcile:
                        reconcile_engine(engine, connector_factory, automatic=True)
            with ingress_lock, session(engine) as conn:
                job = conn.execute(
                    select(event_jobs)
                    .where(event_jobs.c.completed_at.is_(None),
                           event_jobs.c.failed.is_(False))
                    .order_by(event_jobs.c.attempts, event_jobs.c.observation_id).limit(1)
                ).first()
                if job is not None:
                    observation = conn.execute(select(observations).where(
                        observations.c.id == job.observation_id,
                    )).one()
                    incident_id = attach_observation(conn, observation, notifier)
                    if policy is not None:
                        policy.evaluate(conn, incident_id, observation,
                                        defer_execution=connector_factory is not SimConnector)
                    conn.execute(event_jobs.update().where(
                        event_jobs.c.observation_id == job.observation_id,
                    ).values(incident_id=incident_id, completed_at=utcnow()))
            if job is not None:
                continue
        except Exception:
            logger.exception("Noid worker transaction failed")
            if job is not None:
                try:
                    with ingress_lock, session(engine) as conn:
                        attempts = job.attempts + 1
                        conn.execute(event_jobs.update().where(
                            event_jobs.c.observation_id == job.observation_id,
                        ).values(attempts=attempts, failed=attempts >= MAX_JOB_ATTEMPTS))
                        if attempts >= MAX_JOB_ATTEMPTS:
                            audit(conn, "noid", "job_failed", "observation",
                                  job.observation_id, "Processing attempts exhausted")
                except Exception:
                    logger.exception("Could not persist Noid worker failure")
        stop.wait(0.25)
