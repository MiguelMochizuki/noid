"""Packaged evidence from the two synthetic pilot replays."""

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

ARTIFACTS = Path(__file__).with_name("demo_artifacts")
SCENARIOS = {
    "banco-microdebitos": (
        "Banco · Débitos contestados",
        "Três alertas correlacionados em um incidente e uma repetição deduplicada. "
        "A apuração financeira ficou em aberto.",
    ),
    "hospital-iot": (
        "Hospital · Alerta em ativo crítico",
        "A aprovação de contenção foi recusada para o ativo protegido. "
        "Um segundo incidente ficou em revisão por identidade ambígua.",
    ),
}


def render_demo_scenarios() -> str:
    cards = []
    for slug, (title, summary) in SCENARIOS.items():
        url = f"/demo/scenarios/{slug}"
        cards.append(
            f"<div class='card'><h3>{title}</h3><p>{summary}</p>"
            f"<a class='dossier-link' href='{url}/dossier' target='_blank' "
            f"rel='noopener' aria-label='Abrir dossiê: {title}'>Abrir dossiê</a>"
            f"<a class='dossier-link' href='{url}/acceptance' "
            f"aria-label='Baixar ficha em PDF: {title}'>Baixar ficha em PDF</a></div>"
        )
    return (
        "<section class='card'><h2>Cenários da demo</h2>"
        "<p>Registros de replays sintéticos e fichas de aceite fictícias.</p>"
        + "".join(cards) + "</section>"
    )


def register_demo_scenarios(app: FastAPI) -> None:
    @app.get("/demo/scenarios/{scenario}/dossier")
    def dossier(scenario: str):
        if scenario not in SCENARIOS:
            raise HTTPException(404, "Cenário inexistente")
        return FileResponse(
            ARTIFACTS / f"dossie-{scenario}.html", media_type="text/html; charset=utf-8",
            headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"},
        )

    @app.get("/demo/scenarios/{scenario}/acceptance")
    def acceptance(scenario: str):
        if scenario not in SCENARIOS:
            raise HTTPException(404, "Cenário inexistente")
        filename = f"noid-ficha-aceite-{scenario}.pdf"
        return FileResponse(ARTIFACTS / filename, media_type="application/pdf", filename=filename)
