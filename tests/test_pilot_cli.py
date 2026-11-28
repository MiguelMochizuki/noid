from datetime import datetime

import pytest
from sqlalchemy import select

from noid.actions import approve, execute_contain
from noid.cli import main
from noid.connector import SimConnector
from noid.db import actions, bindings, make_engine, session

from conftest import FIXTURES


@pytest.mark.parametrize("existing", [False, True])
def test_pilot_export_leaves_invalid_sqlite_input_untouched(
    tmp_path, monkeypatch, capsys, existing,
):
    database = tmp_path / "lab #1.db"
    if existing:
        database.touch()
    output = tmp_path / "report.html"
    monkeypatch.setenv("NOID_DATABASE_URL", f"sqlite:///{database}")

    assert main(["pilot-evidence", "1", "--synthetic", "--out", str(output)]) == 2
    assert "banco Noid existente" in capsys.readouterr().err
    assert not output.exists()
    assert database.exists() is existing
    if existing:
        assert database.stat().st_size == 0


def test_pilot_export_marks_blocked_identity_as_pending(tmp_path, monkeypatch):
    database = tmp_path / "lab #1.db"
    output = tmp_path / "report.html"
    monkeypatch.setenv("NOID_DATABASE_URL", f"sqlite:///{database}")
    assert main(["replay", "--dir", str(FIXTURES)]) == 0

    engine = make_engine()
    try:
        with session(engine) as conn:
            approval_id = approve(conn, 1, "tester", 1800, "test-pilot-identity")
            action_id = conn.scalar(
                select(actions.c.id).where(actions.c.approval_id == approval_id)
            )
            conn.execute(bindings.update().where(bindings.c.ip == "10.20.30.41")
                         .values(valid_to=datetime(2000, 1, 1)))
            outcome = execute_contain(conn, action_id, SimConnector(conn))
            assert outcome.status == "blocked"
    finally:
        engine.dispose()

    assert main(["pilot-evidence", "1", "--synthetic", "--out", str(output)]) == 0
    html = output.read_text(encoding="utf-8")
    assert "<td>pending_review</td>" in html
    assert "<td>resolved</td>" not in html
    assert "<td>cam-01</td>" in html
    assert "identidade mudou apos aprovacao" in html
    assert "Identidade do ativo precisa de confirmação." in html
