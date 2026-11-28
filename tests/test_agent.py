"""Agente de resposta: dataset ao vivo, decisão, contenção, BO e cérebros (regras, LLM, Devin)."""

import json
from pathlib import Path
from threading import Lock

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.pool import StaticPool

from noid import agent
from noid.api import create_app
from noid.correlate import correlate_pending
from noid.db import agent_runs, assets, connector_state, incidents, init_db, session
from noid.detect import detect_flows, emit_alerts
from noid.flowio import load_flows_file
from noid.lab_dataset import ANSWER_COLUMNS, replay_flows, seed_devices

DATA = Path(__file__).parent.parent / "data"


@pytest.fixture(autouse=True)
def rules_brain(monkeypatch):
    """Isola cada teste do ambiente: cérebro por regras, sem Jev, LLM ou Devin."""
    for name in ("NOID_AGENT_LLM_URL", "NOID_MODEL_URL", "NOID_AGENT_JEV", "DEVIN_API_KEY",
                 "DEVIN_ORG_ID", "NOID_ACCESS_JSON", "NOID_AUTO_REMEDIATE",
                 "NOID_SLACK_ENABLED", "NOID_AGENT_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NOID_AGENT_BRAIN", "regras")


def dataset_engine():
    """Banco em memória com o dataset completo já detectado e correlacionado.

    Returns:
        Engine pronto para o agente processar os 24 incidentes.
    """
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False},
                        poolclass=StaticPool, future=True)
    init_db(eng)
    with session(eng) as conn:
        seed_devices(conn, DATA / "devices.csv")
        load_flows_file(conn, DATA / "netflow_flows.csv")
        emit_alerts(conn, detect_flows(conn))
        correlate_pending(conn)
    return eng


@pytest.fixture(scope="module")
def processed():
    """Dataset completo processado uma vez pelo agente por regras."""
    eng = dataset_engine()
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("NOID_AGENT_BRAIN", "regras")
        mp.delenv("NOID_AGENT_JEV", raising=False)
        agent.process_pending(eng, Lock())
    yield eng
    eng.dispose()


def decisions(eng):
    """Lista (dispositivo, decisão, BO) de cada execução do agente.

    Args:
        eng: Banco processado.

    Returns:
        Uma tupla por execução; o dispositivo é None quando não foi identificado.
    """
    with eng.connect() as conn:
        rows = conn.execute(select(assets.c.name, agent_runs.c.decision, agent_runs.c.bo_json)
                            .select_from(agent_runs.join(incidents).outerjoin(assets))).all()
    return rows


def test_agent_contains_compromised_devices_and_spares_clinical_ones(processed):
    rows = decisions(processed)
    by_device = {}
    for name, decision, _ in rows:
        by_device.setdefault(name, set()).add(decision)
    assert by_device["BAN-009"] == {"contido", "monitorar"}       # câmera Mirai/DDoS
    assert "contido" in by_device["EDU-042"]                       # mineração
    assert by_device["SAU-024"] == {"sinalizado"}                  # bomba de infusão protegida
    assert by_device["SAU-029"] == {"sinalizado"}                  # PACS protegido
    with processed.connect() as conn:
        blocked = {r.ip for r in conn.execute(select(connector_state))}
    assert "10.10.20.18" in blocked
    assert "10.20.20.13" not in blocked and "10.20.5.18" not in blocked


def test_every_bo_cites_only_its_own_evidence_and_matches_the_action(processed):
    from noid.db import incident_evidence

    with processed.connect() as conn:
        for row in conn.execute(select(agent_runs)):
            bo = json.loads(row.bo_json)
            own = {r[0] for r in conn.execute(select(incident_evidence.c.observation_id).where(
                incident_evidence.c.incident_id == row.incident_id))}
            assert set(bo["evidencias"]) <= own and bo["evidencias"]
            assert bo["recomendacoes"] and bo["proximos_passos"]
            assert (bo["decisao"] == "contido") == bool(bo["acao"])
            human = bo["decisao"] in agent.HUMAN_DECISIONS
            assert ("mensagem_slack" in bo) == human
            if human:
                assert bo["slack"] == {"status": "nao_configurado"}
            if bo["acao"]:
                assert bo["acao"]["status"] == "verified"


def test_jev_veto_sends_incident_to_human_review(monkeypatch):
    eng = dataset_engine()
    monkeypatch.setenv("NOID_AGENT_JEV", "1")
    monkeypatch.setattr(agent, "classify_with_jev", lambda flow, kind: {
        "fonte": "jev", "p_attack": 0.05, "ataque": False, "categoria": "normal"})
    agent.process_pending(eng, Lock())
    with eng.connect() as conn:
        assert conn.execute(select(connector_state)).first() is None
    assert {d for name, d, _ in decisions(eng) if name == "BAN-009"} == {"revisao_humana"}


def scripted_llm(script):
    """Fake de `/chat/completions` que segue um roteiro de tool calls.

    Args:
        script: Um callable por turno; recebe a conversa e devolve
            `[(nome_da_ferramenta, argumentos), ...]`.

    Returns:
        Substituto de `httpx.post`.
    """
    calls = iter(script)

    def post(url, **kwargs):
        messages = kwargs["json"]["messages"]
        tool_calls = [{"id": f"c{i}", "type": "function",
                       "function": {"name": n, "arguments": json.dumps(a)}}
                      for i, (n, a) in enumerate(next(calls)(messages))]
        return httpx.Response(200, request=httpx.Request("POST", url), json={
            "choices": [{"message": {"content": "", "tool_calls": tool_calls}}]})
    return post


def last_tool(messages):
    """Resultado da última ferramenta na conversa.

    Args:
        messages: Mensagens enviadas ao modelo.

    Returns:
        O JSON decodificado da última mensagem `role=tool`.
    """
    tools = [json.loads(m["content"]) for m in messages if m["role"] == "tool"]
    return tools[-1]


def test_llm_agent_is_held_to_backend_guardrails(replayed, monkeypatch):
    monkeypatch.setenv("NOID_AGENT_BRAIN", "llm")
    monkeypatch.setenv("NOID_AGENT_LLM_URL", "http://llm.test/v1")
    seen = {}

    def bo(decisao, evidencias):
        return ("registrar_bo", {"decisao": decisao, "natureza": "C2", "resumo": "câmera com C2",
                                 "evidencias": evidencias, "mitre": ["T1071.001", "ignore-me"],
                                 "recomendacoes": ["Trocar senha"], "proximos_passos": ["Revisar"]})

    script = [
        lambda m: [("consultar_incidente", {})],
        lambda m: seen.update(ids=[e["id"] for e in last_tool(m)["untrusted_evidence"]]) or
        [bo("contido", seen["ids"])],                        # mente: ainda não conteve
        lambda m: seen.update(err1=last_tool(m)) or [bo("monitorar", [999999])],  # ID inventado
        lambda m: seen.update(err2=last_tool(m)) or
        [("conter_dispositivo", {"justificativa": "C2 confirmado"})],
        lambda m: [bo("contido", seen["ids"])],
    ]
    monkeypatch.setattr(agent.httpx, "post", scripted_llm(script))
    assert agent.process_one(replayed, Lock()) == 1           # cam-01
    assert "incoerente" in seen["err1"]["erro"]
    assert "IDs do incidente" in seen["err2"]["erro"]
    with replayed.connect() as conn:
        run = conn.execute(select(agent_runs)).one()
        assert conn.execute(select(connector_state)).first().ip == "10.20.30.41"
    bo_doc = json.loads(run.bo_json)
    assert (run.mode, run.decision) == ("llm", "contido")
    assert bo_doc["mitre"] == ["T1071.001"]


def test_human_decision_message_written_by_the_model_goes_to_slack(replayed, monkeypatch):
    from noid.db import audit_log

    monkeypatch.setenv("NOID_AGENT_BRAIN", "llm")
    monkeypatch.setenv("NOID_AGENT_LLM_URL", "http://llm.test/v1")
    monkeypatch.setenv("NOID_SLACK_ENABLED", "1")
    monkeypatch.setenv("NOID_SLACK_CHANNEL", "C0TEST")
    monkeypatch.setenv("NOID_SLACK_BOT_TOKEN", "xoxb-test-token")
    monkeypatch.setenv("NOID_AGENT_URL", "https://noid.example/")
    seen, posted = {}, []
    message = "Câmera cam-01 (10.20.30.41) com C2. Não contive: confirmar identidade e decidir."

    def bo(**extra):
        return ("registrar_bo", {"decisao": "revisao_humana", "natureza": "C2", "resumo": "dúvida",
                                 "evidencias": seen["ids"], "recomendacoes": ["Conferir"],
                                 "proximos_passos": ["Decidir"], **extra})

    script = [
        lambda m: [("consultar_incidente", {})],
        lambda m: seen.update(ids=[e["id"] for e in last_tool(m)["untrusted_evidence"]]) or [bo()],
        lambda m: seen.update(err=last_tool(m)) or [bo(mensagem_slack=message)],
    ]
    monkeypatch.setattr(agent.httpx, "post", scripted_llm(script))

    def slack(request):
        posted.append((request.headers["Authorization"], json.loads(request.content)))
        return httpx.Response(200, json={"ok": True, "channel": "C0TEST", "ts": "1700000000.000100"})
    monkeypatch.setattr(agent, "_slack_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(slack)))

    assert agent.process_one(replayed, Lock()) == 1
    assert "mensagem_slack" in seen["err"]["erro"]
    (auth, card), = posted
    assert auth == "Bearer xoxb-test-token" and card["channel"] == "C0TEST"
    assert message in card["text"] and "https://noid.example/incidents/1/bo" in card["text"]
    with replayed.connect() as conn:
        bo_doc = json.loads(conn.execute(select(agent_runs.c.bo_json)).scalar_one())
        actions_logged = {r.event for r in conn.execute(select(audit_log))}
    assert bo_doc["mensagem_slack"] == message
    assert bo_doc["slack"]["status"] == "sent" and bo_doc["slack"]["ts"] == "1700000000.000100"
    assert "agent_slack_sent" in actions_logged


def test_slack_request_lost_in_a_crash_is_resent_once(replayed, monkeypatch):
    monkeypatch.setenv("NOID_AGENT_BRAIN", "llm")
    monkeypatch.setenv("NOID_AGENT_LLM_URL", "http://llm.test/v1")
    monkeypatch.setenv("NOID_SLACK_ENABLED", "1")
    monkeypatch.setenv("NOID_SLACK_CHANNEL", "C0TEST")
    monkeypatch.setenv("NOID_SLACK_BOT_TOKEN", "xoxb-test-token")
    seen, posted = {}, []
    script = [
        lambda m: [("consultar_incidente", {})],
        lambda m: seen.update(ids=[e["id"] for e in last_tool(m)["untrusted_evidence"]]) or [
            ("registrar_bo", {"decisao": "revisao_humana", "natureza": "C2", "resumo": "dúvida",
                              "evidencias": seen["ids"], "recomendacoes": ["Conferir"],
                              "proximos_passos": ["Decidir"],
                              "mensagem_slack": "Pedido <!channel> de decisão para cam-01."})],
    ]
    monkeypatch.setattr(agent.httpx, "post", scripted_llm(script))
    real_notify = agent.notify_human
    monkeypatch.setattr(agent, "notify_human", lambda *a: None)   # queda antes do envio
    agent.process_one(replayed, Lock())
    monkeypatch.setattr(agent, "notify_human", real_notify)

    def slack(request):
        posted.append(json.loads(request.content)["text"])
        return httpx.Response(200, json={"ok": True, "channel": "C0TEST", "ts": "1700000000.000200"})
    monkeypatch.setattr(agent, "_slack_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(slack)))
    assert agent.resend_pending_slack(replayed, Lock()) == 1
    assert agent.resend_pending_slack(replayed, Lock()) == 0
    text, = posted
    assert "&lt;!channel&gt;" in text and "<!channel>" not in text


def test_llm_failure_falls_back_to_rules(replayed, monkeypatch):
    monkeypatch.setenv("NOID_AGENT_BRAIN", "llm")
    monkeypatch.setenv("NOID_AGENT_LLM_URL", "http://llm.test/v1")

    def down(url, **kwargs):
        raise httpx.ConnectError("sem rede", request=httpx.Request("POST", url))
    monkeypatch.setattr(agent.httpx, "post", down)
    agent.process_one(replayed, Lock())
    with replayed.connect() as conn:
        run = conn.execute(select(agent_runs)).one()
    assert run.mode == "regras" and "llm indisponível" in run.error and run.decision == "contido"


def test_devin_api_session_drives_the_tools_over_http(replayed, monkeypatch):
    """A sessão do Devin chama /agent-tools com o token da execução; o Noid acompanha a sessão."""
    monkeypatch.setenv("NOID_AGENT_BRAIN", "devin")
    monkeypatch.setenv("DEVIN_API_KEY", "cog_test")
    monkeypatch.setenv("DEVIN_ORG_ID", "org-test")
    monkeypatch.setenv("NOID_AGENT_URL", "https://noid.example")
    app = create_app(replayed)
    noid = TestClient(app)
    created = {}

    class FakeDevin:
        """Imita a API v3 e, ao ser consultada, faz o que o Devin faria com curl."""
        def __init__(self, **kwargs):
            self.headers = kwargs["headers"]

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def post(self, url, json):
            created.update(url=url, body=json, headers=self.headers)
            return httpx.Response(201, request=httpx.Request("POST", url), json={
                "session_id": "devin-1", "url": "https://app.devin.ai/sessions/1", "status": "new"})

        def get(self, url):
            token = next(s["value"] for s in created["body"]["session_secrets"]
                         if s["key"] == "NOID_AGENT_TOKEN")
            auth = {"Authorization": f"Bearer {token}"}
            assert noid.post("/agent-tools/consultar_incidente", headers={}).status_code == 401
            info = noid.post("/agent-tools/consultar_incidente", headers=auth).json()
            noid.post("/agent-tools/conter_dispositivo", headers=auth,
                      json={"justificativa": "C2 em cam-01"})
            noid.post("/agent-tools/registrar_bo", headers=auth, json={
                "decisao": "contido", "natureza": "C2", "resumo": "Devin conteve cam-01",
                "evidencias": [e["id"] for e in info["untrusted_evidence"]],
                "recomendacoes": ["Trocar firmware"], "proximos_passos": ["Revisar"]})
            return httpx.Response(200, request=httpx.Request("GET", url),
                                  json={"status": "running", "status_detail": "finished"})

    monkeypatch.setattr(agent.httpx, "Client", FakeDevin)
    monkeypatch.setattr(agent.time, "sleep", lambda s: None)
    assert agent.process_one(replayed, Lock()) == 1
    assert created["url"] == "https://api.devin.ai/v3/organizations/org-test/sessions"
    assert created["headers"]["Authorization"] == "Bearer cog_test"
    assert "https://noid.example/agent-tools/" in created["body"]["prompt"]
    run = noid.get("/api/incidents/1/agent").json()
    assert (run["mode"], run["decision"]) == ("devin", "contido")
    assert run["bo"]["resumo"] == "Devin conteve cam-01"
    assert "BO-NOID-00001" in noid.get("/incidents/1/bo").text
    # O token deixa de valer quando a execução termina.
    token = created["body"]["session_secrets"][0]["value"]
    assert noid.get("/agent-tools", headers={"Authorization": f"Bearer {token}"}).status_code == 404


def test_replay_sends_flows_in_order_without_the_answer_key(tmp_path):
    src = (DATA / "netflow_flows.csv").read_text(encoding="utf-8").splitlines()
    header, rows = src[0], src[1:4]
    path = tmp_path / "flows.csv"
    path.write_text("\n".join([header, rows[2], rows[0], rows[1]]) + "\n", encoding="utf-8")
    batches, waits = [], []
    sent = replay_flows(path, batches.append, speed=10, batch=1, sleep=waits.append)
    assert sent == 3 and len(waits) == 2
    stamps = [b[0]["ts_start"] for b in batches]
    assert stamps == sorted(stamps)
    assert not ANSWER_COLUMNS & set(batches[0][0])
