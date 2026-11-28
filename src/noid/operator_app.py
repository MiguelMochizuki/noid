"""Operator app: a static single-page UI served at /app."""
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

APP_DIR = Path(__file__).with_name("app")
# Revalidate on every load so a redeploy never mixes old and new modules.
NO_CACHE = {"Cache-Control": "no-cache"}


class RevalidatedFiles(StaticFiles):
    def file_response(self, *args, **kwargs):
        response = super().file_response(*args, **kwargs)
        response.headers.update(NO_CACHE)
        return response


def register_operator_app(app: FastAPI) -> None:
    @app.get("/app", response_class=HTMLResponse)
    def operator_app():
        return HTMLResponse((APP_DIR / "index.html").read_text(encoding="utf-8"), headers=NO_CACHE)

    app.mount("/app/assets", RevalidatedFiles(directory=APP_DIR), name="operator-app")
