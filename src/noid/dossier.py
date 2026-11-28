"""Render a self-contained evidence report for one simulator incident."""

from html import escape

from sqlalchemy import and_, or_, select
from sqlalchemy.engine import Connection

from .db import approvals, audit_log


def cell(value):
    return escape(str(value)) if value is not None else "—"


def render_dossier(conn: Connection, payload: dict) -> str:
    incident_id = payload["incident"]["id"]
    return offline_document(
        f"Noid · Incidente #{incident_id}",
        render_dossier_fragment(conn, payload),
    )


def dossier_audit(conn: Connection, incident_id: int, grants, actions):
    return conn.execute(
        select(audit_log).where(or_(
            and_(audit_log.c.entity == "incident", audit_log.c.entity_id == str(incident_id)),
            and_(audit_log.c.entity == "approval",
                 audit_log.c.entity_id.in_([str(row["id"]) for row in grants])),
            and_(audit_log.c.entity == "action",
                 audit_log.c.entity_id.in_([str(row["id"]) for row in actions])),
        )).order_by(audit_log.c.at, audit_log.c.id)
    ).mappings().all()


def render_dossier_fragment(conn: Connection, payload: dict, *, embedded: bool = False) -> str:
    incident = payload["incident"]
    incident_id = incident["id"]
    actions = payload["actions"]
    observations = payload["evidence"]
    grants = conn.execute(
        select(approvals).where(approvals.c.incident_id == incident_id)
        .order_by(approvals.c.id)
    ).mappings().all()
    audit = dossier_audit(conn, incident_id, grants, actions)

    def references(prefix, rows):
        return ", ".join(
            f'<a href="#{prefix}-{row["id"]}">{prefix.upper()}-{row["id"]}</a>'
            for row in rows
        ) or "Sem registro neste incidente"

    controls = [
        ("A.8.16", "Monitoramento", references("obs", observations)),
        ("A.5.25", "Avaliação e decisão sobre eventos",
         references("log", [row for row in audit if row.event == "incident_opened"])),
        ("A.5.26", "Resposta a incidentes",
         references("log", [row for row in audit if row.event in {
             "approved", "applied", "applied_by_state_query", "verified",
             "revert_requested", "reverted",
         }]) + " · " + references("acao", actions)),
        ("A.8.15", "Registro de eventos", '<a href="#timeline">Trilha de auditoria do incidente</a>'
         if audit else "Sem registro neste incidente"),
        ("A.5.28", "Coleta de evidências", references("obs", observations)
         + " · " + references("acao", actions)),
    ]
    mapping = "".join(
        f"<tr><th scope='row'>{code} · {label}</th><td>{links}</td></tr>"
        for code, label, links in controls
    )
    timeline = "".join(
        f'<tr id="log-{row.id}"><td>LOG-{row.id}</td><td>{cell(row.at)}</td>'
        f'<td>{cell(row.actor)}</td><td>{cell(row.event)}</td>'
        f'<td>{cell(row.entity)} #{cell(row.entity_id)} · {cell(row.detail)}</td></tr>'
        for row in audit
    )
    evidence = "".join(
        f'<li id="obs-{row["id"]}"><strong>OBS-{row["id"]}</strong> · '
        f'{cell(row["source"])} / {cell(row["source_event_id"])} · '
        f'{cell(row["observed_at"])} · {cell(row["site"])} / {cell(row["segment"])} · '
        f'{cell(row["src_ip"])} · {cell(row["signature"])}</li>'
        for row in observations
    )
    approvals_html = "".join(
        f'<li>Autorização #{row.id} · {cell(row.operator)} · ativo #{row.target_asset_id} · '
        f'{cell(row.target_ip)} / {cell(row.scope_segment)} · '
        f'válida até {cell(row.valid_until)} UTC</li>'
        for row in grants
    )
    connector = "".join(
        f'<li id="acao-{row["id"]}"><strong>ACAO-{row["id"]}</strong> · '
        f'{cell(row["kind"])} · {cell(row["status"])} · '
        f'regra {cell(row["connector_rule_id"])} · reverte ação {cell(row["reverts_action_id"])}'
        f'<pre>{cell(row["observed_state"])}</pre></li>'
        for row in actions
    )
    asset = payload["asset"]
    target = cell(asset["name"]) if asset else "Ativo em revisão"
    heading = "h2" if embedded else "h1"
    section_heading = "h3" if embedded else "h2"
    return f"""<header>
<{heading}>Dossiê do incidente #{incident_id}</{heading}>
<p>{target} · {cell(incident["src_ip"])} · {cell(incident["segment"])}</p>
<p>Estado atual do incidente: {cell(incident["status"])} · {cell(incident["reason"])}</p>
<p><strong>Laboratório simulado.</strong> A verificação registra o estado da regra no simulador.
O mapeamento indica evidências de apoio para a ISO/IEC 27001:2022.</p>
</header>
<section><{section_heading} id="timeline">Linha do tempo · UTC</{section_heading}>
<table><thead><tr><th>Registro</th><th>Horário</th><th>Autor</th><th>Evento</th><th>Detalhe</th></tr>
</thead><tbody>{timeline}</tbody></table></section>
<section><{section_heading}>Controles do Anexo A</{section_heading}>
<table><thead><tr><th>Controle</th><th>Evidência de apoio</th></tr></thead>
<tbody>{mapping}</tbody></table></section>
<section><{section_heading}>Alertas vinculados</{section_heading}><ul>{evidence}</ul></section>
<section><{section_heading}>Autorizações e estado observado</{section_heading}><ul>{approvals_html}{connector}</ul></section>"""


def offline_document(title: str, content: str) -> str:
    return f"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)}</title>
<style>
body {{ font: 16px/1.55 system-ui, sans-serif; color: #142238; background: #f4f7fb; margin: 0; }}
main {{ max-width: 72rem; margin: auto; padding: clamp(1rem, 4vw, 3rem); }}
section {{ background: white; margin: 1rem 0; padding: 1rem; border: 1px solid #d5deeb;
  border-radius: .6rem; overflow: auto; }}
h1, h2 {{ line-height: 1.2; }}
table {{ border-collapse: collapse; width: 100%; text-align: left; }}
td, th {{ padding: .55rem; border-bottom: 1px solid #d5deeb; vertical-align: top; }}
a {{ color: #064ea2; }} :target {{ background: #fff3c7; }}
pre {{ white-space: pre-wrap; overflow-wrap: anywhere; }}
</style>
</head>
<body><main>
{content}
</main></body></html>"""
