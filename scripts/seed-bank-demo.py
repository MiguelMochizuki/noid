"""Load the bundled synthetic banking sample into the dedicated demo database."""

import gzip
import json
from pathlib import Path

from noid.correlate import correlate_pending
from noid.db import init_db, make_engine, session
from noid.detect import detect_flows, emit_alerts
from noid.flowio import load_flows, parse_flow
from noid.ingest import load_inventory

FIXTURES = Path("fixtures/bank-demo")


def seed() -> dict:
    skipped = 0

    def records():
        nonlocal skipped
        with gzip.open(FIXTURES / "representative.jsonl.gz", "rt", encoding="utf-8") as source:
            for line in source:
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    row = None
                record = parse_flow(row) if isinstance(row, dict) else None
                if record is None:
                    skipped += 1
                else:
                    yield record

    engine = make_engine()
    init_db(engine)
    try:
        with session(engine) as conn:
            assets = load_inventory(conn, FIXTURES / "inventory.json")
            stats = load_flows(conn, records())
            stats["received"] += skipped
            stats["skipped"] += skipped
            alerts = emit_alerts(conn, detect_flows(conn))
            return {"new_assets": assets, "flows": stats, "alerts": alerts,
                    "correlated": correlate_pending(conn)}
    finally:
        engine.dispose()


if __name__ == "__main__":
    print(json.dumps(seed(), ensure_ascii=False))
