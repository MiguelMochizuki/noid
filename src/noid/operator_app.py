"""Operator app: a static single-page UI served at /app."""
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

APP_DIR = Path(__file__).with_name("app")


def register_operator_app(app: FastAPI) -> None:
    @app.get("/app", response_class=HTMLResponse)
    def operator_app():
        return (APP_DIR / "index.html").read_text(encoding="utf-8")

    app.mount("/app/assets", StaticFiles(directory=APP_DIR), name="operator-app")
