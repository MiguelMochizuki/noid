"""CLI do Noid: replay, painel, aprovacao/reversao, simctl e reconciliador."""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

from sqlalchemy import select

from . import actions as act
from .ablate import ablation_engine, load_fixtures, report_markdown, run_ablation, summarize
from .detect import detect_flows, emit_alerts
from .flowio import load_flows_file
from .connector import SimConnector, get_knobs, set_knob
from .correlate import correlate_pending
from .db import (
    actions,
    incidents,
    init_db,
    make_engine,
    session,
)
from .ingest import load_dhcp, load_eve, load_inventory
from .triage import triage_incident


def _engine():
    engine = make_engine()
    init_db(engine)
    return engine


def cmd_init(_args) -> int:
    engine = _engine()
    print("schema pronto")
    return 0


def cmd_replay(args) -> int:
    engine = _engine()
    fixtures = Path(args.dir)
    with session(engine) as conn:
        n_assets = load_inventory(conn, fixtures / "inventory.json")
        n_dhcp = load_dhcp(conn, fixtures / "dhcp-leases.jsonl")
        result = load_eve(conn, fixtures / "eve-replay.jsonl")
        n_inc = correlate_pending(conn)
        print(f"inventario: {n_assets} ativos · dhcp: {n_dhcp} bindings")
        print(f"eve: {result.ingested} observacoes · "
              f"{result.deduplicated} duplicadas · "
              f"{result.skipped} ignoradas")
        print(f"{n_inc} observacoes correlacionadas")
        for inc in conn.execute(
                select(incidents).order_by(incidents.c.id)).all():
            review = f" REVISAO({inc.review_reason})" if inc.needs_review else ""
            print(f"  incidente #{inc.id} [{inc.priority}] "
                  f"{inc.src_ip}/{inc.segment} ativo={inc.asset_id} "
                  f"{inc.signature}{review}")
        if args.triage:
            for inc in conn.execute(
                    select(incidents.c.id)
                    .where(incidents.c.needs_review.is_(False))).all():
                r = triage_incident(conn, inc.id)
                print(f"  triagem incidente #{inc.id}: {r.status}"
                      + (f" ({r.error})" if r.error else ""))
    return 0


def cmd_incidents(_args) -> int:
    engine = _engine()
    with engine.connect() as conn:
        for inc in conn.execute(
                select(incidents).order_by(incidents.c.id)).all():
            print(json.dumps(dict(inc._mapping), default=str))
    return 0


def cmd_approve(args) -> int:
    engine = _engine()
    with session(engine) as conn:
        try:
            approval_id = act.approve(
                conn, args.incident, args.operator, args.ttl,
                idempotency_key=args.key or f"cli-{uuid.uuid4().hex[:8]}")
            action_id = conn.execute(
                select(actions.c.id).where(
                    actions.c.approval_id == approval_id)).scalar_one()
            out = act.execute_contain(conn, action_id, SimConnector(conn))
            print(f"acao {out.action_id}: {out.status}"
                  + (f" — {out.detail}" if out.detail else ""))
            return 0 if out.ok else 1
        except act.PolicyError as exc:
            print(f"aprovacao recusada: {exc}")
            return 2


def cmd_revert(args) -> int:
    engine = _engine()
    with session(engine) as conn:
        try:
            out = act.revert(conn, args.incident, args.operator,
                             SimConnector(conn))
            print(f"reversao {out.action_id}: {out.status}"
                  + (f" — {out.detail}" if out.detail else ""))
            return 0 if out.ok else 1
        except act.PolicyError as exc:
            print(f"reversao recusada: {exc}")
            return 2


def cmd_simctl(args) -> int:
    engine = _engine()
    with session(engine) as conn:
        sim = SimConnector(conn)
        if args.simctl_cmd == "state":
            rows = sim.all_state()
            if not rows:
                print("estado simulado vazio")
            for r in rows:
                print(json.dumps(r, default=str))
        elif args.simctl_cmd == "reset":
            sim.reset()
            print("estado simulado limpo")
        elif args.simctl_cmd == "chaos":
            set_knob(conn, args.key, args.value)
            print(f"{args.key} = {args.value}")
        elif args.simctl_cmd == "knobs":
            print(json.dumps(get_knobs(conn)))
    return 0


def cmd_reconcile(_args) -> int:
    engine = _engine()
    with session(engine) as conn:
        report = act.reconcile(conn, SimConnector(conn))
        print(json.dumps(report))
    return 0


def cmd_investigate(args) -> int:
    from .investigate import investigate, render_markdown

    engine = _engine()
    try:
        with engine.connect() as conn:
            try:
                inv = investigate(conn, args.incident)
            except KeyError:
                print(f"Incidente #{args.incident} inexistente", file=sys.stderr)
                return 2
        if args.json:
            print(json.dumps({"recommendation": inv.recommendation,
                              "justification": inv.justification,
                              "findings": inv.findings,
                              "facts": inv.facts,
                              "evidence_refs": inv.evidence_refs},
                             default=str))
        else:
            print(render_markdown(inv))
        return 0
    finally:
        engine.dispose()


def cmd_flows_ingest(args) -> int:
    engine = _engine()
    try:
        with session(engine) as conn:
            stats = load_flows_file(conn, Path(args.file))
            print(f"fluxos: {stats['ingested']} novos, "
                  f"{stats['deduplicated']} dup, {stats['skipped']} skip")
            if not args.no_detect:
                alerts = detect_flows(conn)
                emit = emit_alerts(conn, alerts, enqueue=False)
                n_inc = correlate_pending(conn)
                print(f"detectores: {emit['emitted']} alertas "
                      f"({emit['deduplicated']} dup) · "
                      f"{n_inc} observacoes correlacionadas")
        return 0
    finally:
        engine.dispose()


def cmd_flows_detect(_args) -> int:
    engine = _engine()
    try:
        with session(engine) as conn:
            alerts = detect_flows(conn)
            emit = emit_alerts(conn, alerts, enqueue=False)
            n_inc = correlate_pending(conn)
            print(f"{emit['emitted']} alertas emitidos "
                  f"({emit['deduplicated']} dup) · {n_inc} correlacionadas")
        return 0
    finally:
        engine.dispose()


def cmd_eval_flows(args) -> int:
    from .ablate import ablation_engine
    from .floweval import report_markdown, run_eval

    engine = ablation_engine(args.db)
    try:
        report = run_eval(Path(args.flows), Path(args.devices),
                          Path(args.incidents), engine)
        if args.json:
            print(json.dumps({
                "recall": report.recall, "precision": report.precision,
                "alerts_total": report.alerts_total,
                "incidents": [r.__dict__ for r in report.incidents]},
                default=str))
        else:
            print(report_markdown(report))
        return 0
    finally:
        engine.dispose()


def cmd_ablate(args) -> int:
    engine = ablation_engine(args.db)
    try:
        load_fixtures(engine, args.dir)
        with session(engine) as conn:
            rows = run_ablation(conn, model_url=args.model_url,
                                only_reviewed=args.reviewed_only)
            summary = summarize(rows)
        text = report_markdown(rows, summary)
        if args.json:
            print(json.dumps({"summary": summary,
                              "incidents": [r.__dict__ for r in rows]},
                             default=str))
        else:
            if args.out:
                Path(args.out).write_text(text)
                print(f"relatorio em {args.out}")
            print(text)
        return 0
    finally:
        engine.dispose()


def cmd_serve(args) -> int:
    import uvicorn

    from .api import create_app
    engine = _engine()
    app = create_app(engine)
    print(f"painel em http://{args.host}:{args.port}")
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_dossier(args) -> int:
    from .api import detail_payload
    from .dossier import render_dossier

    engine = _engine()
    try:
        with engine.connect() as conn:
            payload = detail_payload(conn, args.incident)
            if "error" in payload:
                print(f"Incidente #{args.incident} inexistente", file=sys.stderr)
                return 2
            report = render_dossier(conn, payload)
        args.out.write_text(report, encoding="utf-8")
    except OSError as exc:
        print(f"Falha ao gravar dossiê: {exc}", file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    print(f"Dossiê gravado em {args.out}")
    return 0


def cmd_pilot_evidence(args) -> int:
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import SQLAlchemyError

    from .api import detail_payload
    from .db import connector_deployment, database_url
    from .dossier import dossier_audit
    from .pilot_collection import collection_evidence
    from .pilot_report import render_pilot_report
    from .pilot_response import response_evidence

    url = make_url(database_url())
    if url.get_backend_name() == "sqlite":
        filename = url.database
        if not filename or filename in {":memory:", "file::memory:"} or url.query.get("mode") == "memory":
            print("Use um arquivo SQLite existente para exportar evidências", file=sys.stderr)
            return 2
        if url.query.get("uri") != "true" or not filename.startswith("file:"):
            filename = Path(filename).absolute().as_uri()
        url = url.set(database=filename).update_query_dict({"mode": "ro", "uri": "true"})

    engine = make_engine(url)
    try:
        with engine.connect() as conn:
            if conn.scalar(select(connector_deployment.c.mode)) is not None:
                print("Use um banco do simulador para exportar evidências sintéticas", file=sys.stderr)
                return 2
            payload = detail_payload(conn, args.incident)
            if "error" in payload:
                print(f"Incidente #{args.incident} inexistente", file=sys.stderr)
                return 2
            payload["audit"] = [dict(row) for row in dossier_audit(
                conn, args.incident, payload["approvals"], payload["actions"],
            )]
            incident = payload["incident"]
            report = render_pilot_report(
                collection_evidence(payload), response_evidence(payload),
                incident_id=args.incident,
                site=next((row["site"] for row in payload["evidence"]), "lab"),
                segment=incident["segment"], environment="synthetic",
            )
        with args.out.open("x", encoding="utf-8") as output:
            output.write(report)
    except SQLAlchemyError:
        print("Não foi possível ler um banco Noid existente", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Falha ao gravar evidências: {exc}", file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    print(f"Evidências gravadas em {args.out}")
    return 0


def cmd_agent_seed(args) -> int:
    """`noid agent seed`: cadastra os dispositivos do dataset.

    Args:
        args: Argumentos da CLI (`devices`).

    Returns:
        Código de saída.
    """
    from .lab_dataset import seed_devices

    engine = _engine()
    try:
        with session(engine) as conn:
            print(f"{seed_devices(conn, args.devices)} dispositivos cadastrados")
        return 0
    finally:
        engine.dispose()


def cmd_agent_replay(args) -> int:
    """`noid agent replay`: envia o dataset ao vivo para `POST /api/flows`.

    Usa `NOID_FEED_TOKEN` como Bearer quando a API exige credenciais.

    Args:
        args: Argumentos da CLI (`flows`, `url`, `speed`, `batch`).

    Returns:
        Código de saída.

    Raises:
        httpx.HTTPStatusError: Se a API recusar um lote.
    """
    import os

    import httpx

    from .lab_dataset import replay_flows

    token = os.getenv("NOID_FEED_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    url = args.url.rstrip("/") + "/api/flows"
    with httpx.Client(timeout=120, headers=headers) as client:
        def post(chunk):
            resp = client.post(url, json={"flows": chunk})
            resp.raise_for_status()
            body = resp.json()
            print(f"{chunk[0]['ts_start'][:16]} · {len(chunk)} fluxos · "
                  f"{body['alerts']['emitted']} alertas novos", flush=True)

        sent = replay_flows(args.flows, post, speed=args.speed, batch=args.batch)
    print(f"Replay concluído: {sent} fluxos")
    return 0


def cmd_demo(args) -> int:
    """`noid demo`: sobe a demo completa com um comando, sem login nem configuração.

    Recria o banco SQLite, cadastra os dispositivos do dataset, liga o agente,
    abre o servidor sem autenticação no loopback e envia os fluxos do dia ao
    próprio servidor com o relógio acelerado. Variáveis do ambiente que
    mudariam o modo (credenciais, nftables, Slack, pausa) são ignoradas.

    Args:
        args: Argumentos da CLI (`host`, `port`, `speed`, `db`).

    Returns:
        Código de saída.
    """
    import threading
    import time

    import httpx
    import uvicorn

    from .api import create_app
    from .lab_dataset import replay_flows, seed_devices

    root = Path(__file__).resolve().parents[2]
    db = Path(args.db).resolve()
    db.unlink(missing_ok=True)
    os.environ["NOID_DATABASE_URL"] = f"sqlite:///{db}"
    for name in ("NOID_ACCESS_JSON", "NOID_CONNECTOR", "NOID_SLACK_ENABLED",
                 "NOID_PAUSE_CONTAINMENT", "NOID_AUTO_REMEDIATE"):
        os.environ.pop(name, None)
    os.environ["NOID_AGENT"] = "1"
    engine = _engine()
    with session(engine) as conn:
        devices = seed_devices(conn, root / "data/devices.csv")
    app = create_app(engine)
    base = f"http://127.0.0.1:{args.port}"

    def feed():
        with httpx.Client(timeout=120) as client:
            for _ in range(150):  # espera o servidor subir
                try:
                    client.get(base + "/api/health").raise_for_status()
                    break
                except httpx.HTTPError:
                    time.sleep(0.2)
            sent = replay_flows(root / "data/netflow_flows.csv",
                                lambda chunk: client.post(base + "/api/flows", json={"flows": chunk})
                                .raise_for_status(), speed=args.speed)
        print(f"Replay concluído: {sent} fluxos. O agente termina os incidentes em segundos.",
              flush=True)

    threading.Thread(target=feed, daemon=True).start()
    page = f"http://localhost:{args.port}"
    print(f"""Noid · demo pronta ({devices} dispositivos, conector simulado, sem login)

  App do operador ....... {page}/app
  Fila de incidentes .... {page}/operacao
  Decisões do agente .... {page}/api/agent
  BO de um incidente .... {page}/incidents/<id>/bo

O dia de tráfego chega ao vivo ({args.speed:g}x). Ctrl+C encerra.""", flush=True)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_agent_run(_args) -> int:
    """`noid agent run`: processa uma vez os incidentes pendentes, sem servidor.

    Args:
        _args: Não usado.

    Returns:
        Código de saída.
    """
    from threading import Lock

    from .agent import process_pending

    engine = _engine()
    try:
        done = process_pending(engine, Lock())
        with engine.connect() as conn:
            from .db import agent_runs
            rows = conn.execute(select(agent_runs.c.incident_id, agent_runs.c.mode,
                                       agent_runs.c.decision)
                                .where(agent_runs.c.incident_id.in_(done))).all()
        for row in rows:
            print(f"#{row.incident_id} {row.decision} ({row.mode})")
        print(f"{len(done)} incidentes processados pelo agente")
        return 0
    finally:
        engine.dispose()


def cmd_agent_bo(args) -> int:
    """`noid agent bo`: mostra o BO em JSON ou o exporta em HTML.

    Args:
        args: Argumentos da CLI (`incident`, `out` opcional).

    Returns:
        0, ou 2 se o incidente ainda não tem BO.
    """
    from .agent import render_bo
    from .db import agent_runs

    engine = _engine()
    try:
        with engine.connect() as conn:
            raw = conn.scalar(select(agent_runs.c.bo_json).where(
                agent_runs.c.incident_id == args.incident))
        if not raw:
            print(f"Incidente #{args.incident} sem BO do agente", file=sys.stderr)
            return 2
        bo = json.loads(raw)
        if args.out:
            args.out.write_text(render_bo(bo), encoding="utf-8")
            print(f"BO gravado em {args.out}")
        else:
            print(json.dumps(bo, ensure_ascii=False, indent=2))
        return 0
    finally:
        engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="noid", description="Noid — demo de laboratorio")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="cria o schema").set_defaults(fn=cmd_init)

    p = sub.add_parser("replay", help="ingere fixtures e correlaciona")
    p.add_argument("--dir", default="fixtures", help="diretorio de fixtures")
    p.add_argument("--triage", action="store_true",
                   help="tenta triagem pelo modelo local")
    p.set_defaults(fn=cmd_replay)

    sub.add_parser("incidents", help="lista incidentes (JSON)") \
        .set_defaults(fn=cmd_incidents)

    p = sub.add_parser("investigate",
                       help="dossie de investigacao do incidente")
    p.add_argument("incident", type=int)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_investigate)

    p = sub.add_parser("approve", help="aprova e executa contencao")
    p.add_argument("incident", type=int)
    p.add_argument("--operator", required=True)
    p.add_argument("--ttl", type=int, default=1800, help="segundos")
    p.add_argument("--key", default=None, help="chave de idempotencia")
    p.set_defaults(fn=cmd_approve)

    p = sub.add_parser("revert", help="reverte contencao")
    p.add_argument("incident", type=int)
    p.add_argument("--operator", required=True)
    p.set_defaults(fn=cmd_revert)

    p = sub.add_parser("dossier", help="exporta o dossiê HTML do simulador")
    p.add_argument("incident", type=int)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(fn=cmd_dossier)

    p = sub.add_parser("pilot-evidence", help="exporta HTML de um piloto sintético")
    p.add_argument("incident", type=int)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--synthetic", action="store_true", required=True,
                   help="confirma que o banco contém registros sintéticos de laboratório")
    p.set_defaults(fn=cmd_pilot_evidence)

    p = sub.add_parser("simctl", help="conector simulado")
    p.add_argument("simctl_cmd",
                   choices=["state", "reset", "chaos", "knobs"])
    p.add_argument("key", nargs="?")
    p.add_argument("value", nargs="?")
    p.set_defaults(fn=cmd_simctl)

    sub.add_parser("reconcile", help="retoma pendencias e vence expiradas") \
        .set_defaults(fn=cmd_reconcile)

    p = sub.add_parser("ablate",
                       help="compara triagem com modelo vs. regras")
    p.add_argument("--dir", default="fixtures",
                   help="diretorio de fixtures para o banco descartavel")
    p.add_argument("--db", default="sqlite://",
                   help="banco da ablacao (padrao: sqlite temporario)")
    p.add_argument("--model-url", default=None,
                   help="URL do modelo (padrao: NOID_MODEL_URL)")
    p.add_argument("--reviewed-only", action="store_true",
                   help="avalia apenas incidentes sem revisao pendente")
    p.add_argument("--json", action="store_true",
                   help="saida em JSON")
    p.add_argument("--out", default=None, help="grava relatorio markdown")
    p.set_defaults(fn=cmd_ablate)

    p = sub.add_parser("flows", help="agente de analise de trafego")
    fsub = p.add_subparsers(dest="flows_cmd", required=True)
    fp = fsub.add_parser("ingest", help="ingere arquivo de fluxos e detecta")
    fp.add_argument("file", help="CSV ou JSONL de fluxos")
    fp.add_argument("--no-detect", action="store_true",
                    help="so armazena, sem rodar detectores")
    fp.set_defaults(fn=cmd_flows_ingest)
    fsub.add_parser("detect", help="roda detectores nos fluxos armazenados") \
        .set_defaults(fn=cmd_flows_detect)

    p = sub.add_parser("eval-flows",
                       help="avalia detectores contra o gabarito do dataset")
    p.add_argument("--flows", default="data/netflow_flows.csv")
    p.add_argument("--devices", default="data/devices.csv")
    p.add_argument("--incidents", default="data/incidents.csv")
    p.add_argument("--db", default="sqlite://",
                   help="banco da avaliacao (padrao: sqlite temporario)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_eval_flows)

    p = sub.add_parser("agent", help="agente de resposta (LLM com ferramentas)")
    asub = p.add_subparsers(dest="agent_cmd", required=True)
    ap = asub.add_parser("seed", help="cadastra os dispositivos do dataset")
    ap.add_argument("--devices", type=Path, default=Path("data/devices.csv"))
    ap.set_defaults(fn=cmd_agent_seed)
    ap = asub.add_parser("replay", help="envia os fluxos do dataset ao vivo para a API")
    ap.add_argument("--flows", type=Path, default=Path("data/netflow_flows.csv"))
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--speed", type=float, default=720,
                    help="aceleração do relógio (720 = 24h em 2 min; 0 = sem espera)")
    ap.add_argument("--batch", type=int, default=500)
    ap.set_defaults(fn=cmd_agent_replay)
    asub.add_parser("run", help="processa incidentes pendentes uma vez") \
        .set_defaults(fn=cmd_agent_run)
    ap = asub.add_parser("bo", help="mostra ou exporta o BO de um incidente")
    ap.add_argument("incident", type=int)
    ap.add_argument("--out", type=Path)
    ap.set_defaults(fn=cmd_agent_bo)

    p = sub.add_parser("demo", help="sobe a demo completa (agente + tráfego ao vivo, sem login)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--speed", type=float, default=720,
                   help="aceleração do relógio (720 = 24h em 2 min; 0 = tudo de uma vez)")
    p.add_argument("--db", default="noid-demo.db", help="banco SQLite, recriado a cada execução")
    p.set_defaults(fn=cmd_demo)

    p = sub.add_parser("serve", help="sobe o painel")
    p.add_argument("--host", default=os.environ.get("NOID_HOST") or "127.0.0.1",
                   help="interface (NOID_HOST; 0.0.0.0 em contêiner)")
    p.add_argument("--port", type=int,
                   default=os.environ.get("NOID_PORT") or os.environ.get("PORT") or "8080",
                   help="porta (NOID_PORT ou PORT da plataforma)")
    p.set_defaults(fn=cmd_serve)

    args = parser.parse_args(argv)
    if args.cmd in {"approve", "revert", "reconcile", "simctl", "dossier"}:
        from .db import connector_deployment

        engine = _engine()
        try:
            with engine.connect() as conn:
                if conn.scalar(select(connector_deployment.c.mode)) is not None:
                    parser.error("Use the authenticated API for a native firewall database")
        finally:
            engine.dispose()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
