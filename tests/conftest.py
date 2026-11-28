from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from noid.correlate import correlate_pending
from noid.db import init_db, session
from noid.ingest import load_dhcp, load_eve, load_inventory

FIXTURES = Path(__file__).parent.parent / "fixtures"


@pytest.fixture()
def engine():
    eng = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    init_db(eng)
    yield eng
    eng.dispose()


@pytest.fixture()
def replayed(engine):
    """Banco com o replay completo das fixtures."""
    with session(engine) as conn:
        load_inventory(conn, FIXTURES / "inventory.json")
        load_dhcp(conn, FIXTURES / "dhcp-leases.jsonl")
        load_eve(conn, FIXTURES / "eve-replay.jsonl")
        correlate_pending(conn)
    return engine
