"""Render the pilot evidence and its limitations as a single offline document."""

from .dossier import cell, offline_document


def _section(anchor: str, heading: str, body: str) -> str:
    return f'<section><h2 id="{anchor}">{heading}</h2>{body}</section>'


def _table(rows: list[dict], columns: tuple[tuple[str, str], ...]) -> str:
    if not rows:
        return "<p>Pendente · nenhum registro disponível nesta exportação.</p>"
    headings = "".join(f'<th scope="col">{label}</th>' for _, label in columns)
    body = "".join(
        "<tr>" + "".join(f"<td>{cell(row.get(key))}</td>" for key, _ in columns) + "</tr>"
        for row in rows
    )
    return f"<table><thead><tr>{headings}</tr></thead><tbody>{body}</tbody></table>"


def render_pilot_report(
    collection: dict, response: dict, *, incident_id: int,
    site: str, segment: str, environment: str,
) -> str:
    assessment = collection["assessment"]
    observations = collection["observations"]
    approvals = response["approvals"]
    actions = response["actions"]
    events = response["action_events"]
    audit = response["audit"]
    traffic = response["traffic_effect"]
    title = f"Noid · Evidências do piloto · Incidente #{incident_id}"
    header = f"""<header>
<h1>Dossiê de evidências do piloto</h1>
<p>Incidente #{cell(incident_id)} · Site {cell(site)} · Segmento {cell(segment)}</p>
<p>Classificação da evidência · <strong>{cell(environment)}</strong></p>
<p>Registros de apoio à ISO/IEC 27001:2022 no escopo indicado.</p>
</header>"""
    controls = _section("controles", "Controles do Anexo A", """
<ul>
<li>A.8.16 · Monitoramento · <a href="#observacoes">Alertas e proveniência</a></li>
<li>A.5.25 · Avaliação de eventos · <a href="#avaliacao">Avaliação registrada</a></li>
<li>A.5.26 · Resposta a incidentes · <a href="#resposta">Autorizações, ações e verificação</a></li>
<li>A.8.15 · Registro de eventos · <a href="#trilha">Eventos de ação e auditoria</a></li>
<li>A.5.28 · Coleta de evidências · <a href="#indice">Índice e preservação</a></li>
</ul>""")
    alert_table = _table(observations, (
        ("id", "Registro Noid"), ("source", "Fonte"), ("source_event_id", "ID na fonte"),
        ("observed_at", "Ocorrência"), ("received_at", "Recebimento"), ("site", "Site"),
        ("segment", "Segmento"), ("src_ip", "Origem"), ("signature", "Assinatura"),
    ))
    assessment_table = _table([assessment], (
        ("opened_at", "Abertura"), ("asset_id", "ID do ativo registrado"),
        ("asset_name", "Ativo registrado"), ("identity_status", "Estado da identidade"),
        ("triage_status", "Triagem"),
        ("review_reason", "Motivo da revisão"), ("reason", "Motivo registrado"),
        ("rule_version", "Versão da regra"),
    ))
    approvals_table = _table(approvals, (
        ("id", "Autorização"), ("operator", "Operador"), ("created_at", "Registro"),
        ("valid_until", "Validade"), ("action", "Ação autorizada"),
        ("target_asset_id", "Ativo"), ("target_ip", "IP"), ("scope_segment", "Segmento"),
    ))
    actions_table = _table(actions, (
        ("id", "Ação"), ("kind", "Tipo"), ("status", "Estado"),
        ("approval_id", "Autorização"), ("connector_rule_id", "Regra"),
        ("reverts_action_id", "Ação revertida"), ("updated_at", "Atualização"),
        ("last_error", "Erro registrado"),
    ))
    connector_rows = [
        {"id": action["id"], **action["connector_observation"]} for action in actions
    ]
    connector_table = _table(connector_rows, (
        ("id", "Ação"), ("status", "Observação"), ("rules", "Regras observadas"),
    ))
    events_table = _table(events, (
        ("id", "Registro"), ("action_id", "Ação"), ("at", "Horário"),
        ("event", "Evento"), ("detail", "Detalhe"),
    ))
    audit_table = _table(audit, (
        ("id", "Registro"), ("at", "Horário"), ("actor", "Autor"), ("event", "Evento"),
        ("entity", "Entidade"), ("entity_id", "ID da entidade"), ("detail", "Detalhe"),
    ))
    index = "<ul>" + "".join(
        f'<li><a href="#{anchor}">{label}</a> · {len(rows)} registro(s)</li>'
        for anchor, label, rows in (
            ("observacoes", "Alertas vinculados", observations),
            ("resposta", "Autorizações", approvals),
            ("resposta", "Ações", actions),
            ("trilha", "Eventos de ação", events),
            ("trilha", "Auditoria", audit),
        )
    ) + "</ul>"
    gaps = _table([*collection["gaps"], {
        "control": "A.5.26", "detail": traffic["reason"],
    }, {
        "control": "A.5.28",
        "detail": "Pendente · validar acesso, retenção e preservação com o cliente piloto.",
    }], (("control", "Controle"), ("detail", "Lacuna")))
    content = "".join((
        header,
        controls,
        _section("observacoes", "Alertas e proveniência", alert_table),
        _section("avaliacao", "Avaliação registrada", assessment_table),
        _section("resposta", "Resposta a incidentes",
                 f"<h3>Autorizações</h3>{approvals_table}<h3>Ações</h3>{actions_table}"
                 f"<h3>Estado observado no conector</h3>{connector_table}"
                 f"<h3>Efeito observado no tráfego</h3>"
                 f"<p>{cell(traffic['status'])} · {cell(traffic['reason'])}</p>"),
        _section("trilha", "Trilha de eventos",
                 f"<h3>Eventos de ação</h3>{events_table}<h3>Auditoria</h3>{audit_table}"),
        _section("indice", "Índice de evidências e preservação", index),
        _section("lacunas", "Lacunas para validação no piloto", gaps),
    ))
    return offline_document(title, content)
