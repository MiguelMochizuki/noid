"""Render a standalone security readiness self-assessment."""

from datetime import datetime, timezone
from html import escape

from .dossier import offline_document


GAPS = (
    ("4–5 · Contexto e liderança",
     "Confirmar o escopo, aprovar a política de segurança e atribuir responsabilidades."),
    ("6 · Planejamento",
     "Avaliar e tratar riscos, definir objetivos e preparar a Declaração de Aplicabilidade."),
    ("7–8 · Apoio e operação",
     "Documentar processos e demonstrar como eles funcionam no ambiente declarado."),
    ("9–10 · Avaliação e melhoria",
     "Medir resultados, realizar auditoria interna e registrar ações corretivas."),
    ("Anexo A · Controles aplicáveis",
     "Justificar sua seleção e reunir evidências da operação dos controles no ambiente real."),
)


def render_readiness(project: str, scope: str, dossier_fragment: str | None) -> str:
    """Embed only a fragment produced by the trusted Noid dossier renderer."""
    generated_at = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
    scope_text = f"{escape(scope)} · Declarado pelo participante" if scope else "Pendente"
    gap_rows = "".join(
        f'<tr><th scope="row">{requirement}</th><td>Pendente</td><td>{gap}</td></tr>'
        for requirement, gap in GAPS
    )
    evidence_summary = (
        '<p><strong>Evidência de laboratório simulado.</strong> '
        'O <a href="#evidencias">dossiê abaixo</a> demonstra a coleta de registros no Noid. '
        'As evidências do ambiente do participante estão pendentes.</p>'
        if dossier_fragment else
        '<p><strong>Pendente.</strong> Relatório gerado sem exemplo de laboratório. '
        'As evidências do ambiente do participante estão pendentes.</p>'
    )
    evidence = (
        f'<article id="evidencias">{dossier_fragment}</article>' if dossier_fragment else ""
    )
    return offline_document(f"Noid · Prontidão em segurança · {project}", f"""<header>
<h1>Relatório de prontidão em segurança</h1>
<p>Autoavaliação inicial · ISO/IEC 27001:2022 · {generated_at}</p>
<p>Este relatório ajuda a preparar evidências para auditoria. A certificação depende
da avaliação do sistema de gestão por um organismo certificador.</p>
<dl>
<dt>Projeto declarado</dt><dd>{escape(project)}</dd>
<dt>Escopo</dt><dd>{scope_text}</dd>
</dl>
</header>
<section>
<h2>Evidências</h2>
{evidence_summary}
</section>
<section>
<h2>Lacunas e próximos passos</h2>
<table>
<thead><tr><th>Requisito</th><th>Estado</th><th>Próximo passo</th></tr></thead>
<tbody>{gap_rows}</tbody>
</table>
</section>
{evidence}""")
