"""Opt-in demo: synthetic triage, simulated containment and a live Devin CLI run."""
from __future__ import annotations

import difflib
import json
import os
import runpy
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse

from .connector import SimConnector
from .db import init_db, make_engine

TARGET = "192.0.2.17"
NEIGHBOR = "192.0.2.18"
SEGMENT = "lab-demo"
PROMPT = (
    "Synthetic Noid case: gateway-17 reported an unexpected diagnostics signal "
    "after a factory profile update. Correct gateway.json so that diagnostics are "
    "disabled on first boot. Preserve the remaining fields. Edit only gateway.json. "
    "Keep the supplied regression test as written. Do not publish anything."
)


def classify_gateway() -> dict:
    """Classify only the fixed synthetic flow, using the batch integration's request format."""
    if os.getenv("NOID_JEV_REPLAY") == "1":
        return {"source": "replay", "reason": "Modo replay ativado"}

    try:
        script = Path(__file__).resolve().parents[2] / "integrations/jev/simple_jev_classify.py"
        integration = runpy.run_path(str(script))
        features = ["Device Type", "Dst Port", "Packets", "Bytes", "Direction", "Remote Scope"]
        normal = dict(zip(features, ["IoT gateway", "443", "15", "3600", "outbound", "internal"]))
        diagnostic = dict(zip(features, ["IoT gateway", "8443", "110", "96000", "outbound", "internal"]))
        flow = diagnostic | {"Packets": "101", "Bytes": "87000"}
        categories = {
            "normal": "Regular gateway traffic",
            "unexpected_diagnostics": "Unexpected diagnostics service traffic",
        }
        model = os.getenv("SIMPLE_JEV_MODEL") or integration["DEMO_MODEL"]
        body = integration["build_request"](
            model, {"features": features}, categories, flow,
            [normal | {"category": "normal"}, diagnostic | {"category": "unexpected_diagnostics"}],
        )
        key = os.getenv("FEATHERLESS_API_KEY")
        default_url = "https://api.featherless.ai/v1/classifier" if key else integration["DEMO_URL"]
        url = os.getenv("SIMPLE_JEV_URL") or default_url
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        response = httpx.post(url, json=body, headers=headers, timeout=8)
        response.raise_for_status()
        payload = response.json()
        answers = payload["answers"]
        category = answers["category"]["choice"]
        score = answers["is_attack"]["noul"]
        if category not in categories or type(score) not in (int, float) or not 0 <= score <= 1:
            raise ValueError("Unexpected classifier result")
        return {"source": "live", "category": category, "score": score}
    except httpx.HTTPStatusError as exc:
        reason = f"Classificador respondeu HTTP {exc.response.status_code}"
    except httpx.TimeoutException:
        reason = "Tempo limite do classificador"
    except (httpx.RequestError, OSError, KeyError, TypeError, ValueError):
        reason = "Classificador indisponível ou resposta inválida"
    return {"source": "replay", "reason": reason}


def capture(command: list[str], folder: Path, timeout: int = 10):
    return subprocess.run(command, cwd=folder, text=True, capture_output=True, timeout=timeout)


def prepare_correction(fixture: Path, devin: str, artifact: Path | None = None) -> dict:
    with TemporaryDirectory(prefix="noid-gateway-") as directory:
        folder = Path(directory)
        config = folder / "gateway.json"
        test = folder / "test_gateway_defaults.py"
        shutil.copy(fixture / "gateway.original.json", config)
        shutil.copy(fixture / test.name, test)
        original = config.read_text()
        expected = json.loads(original) | {"diagnostics_enabled": False}
        test_source = test.read_text()
        command = [sys.executable, "-m", "unittest", "-v", test.stem]
        before = capture(command, folder)
        if before.returncode != 1 or "AssertionError: True is not False" not in before.stderr:
            raise RuntimeError("A configuração inicial não reproduziu a falha esperada.")
        run = capture(
            [devin, "--process-model", "in-process", "--permission-mode", "accept-edits",
             "--respect-workspace-trust", "false", "-p", PROMPT],
            folder, timeout=240,
        )
        if run.returncode:
            raise RuntimeError("O Devin CLI retornou erro. Confira a autenticação e tente novamente.")
        revised = config.read_text()
        if json.loads(revised) != expected or test.read_text() != test_source:
            raise RuntimeError("A alteração do Devin divergiu do escopo esperado.")
        after = capture(command, folder)
        if after.returncode:
            raise RuntimeError("O teste de regressão falhou após a alteração do Devin.")
        patch = "".join(difflib.unified_diff(
            original.splitlines(keepends=True), revised.splitlines(keepends=True),
            fromfile="a/gateway.json", tofile="b/gateway.json",
        ))
        if artifact is not None:
            artifact.write_text(revised)
        return {
            "phase": "ready",
            "diff": patch,
            "before": before.stderr.replace(str(folder.resolve()) + os.sep, ""),
            "after": after.stderr.replace(str(folder.resolve()) + os.sep, ""),
        }


def register_demo(app: FastAPI) -> bool:
    if os.getenv("NOID_POST_INCIDENT_DEMO") != "1":
        return False
    fixture = Path(os.environ.get(
        "NOID_GATEWAY_FIXTURE", Path(__file__).resolve().parents[2] / "fixtures/gateway-defaults",
    ))
    rehearsal_file = os.getenv("NOID_DEMO_REHEARSAL")
    rehearsal = json.loads(Path(rehearsal_file).read_text()) if rehearsal_file else None
    lock = Lock()
    result = {"phase": "idle"}

    def work():
        try:
            evidence = prepare_correction(fixture, os.getenv("NOID_DEVIN_BIN", "devin"))
        except subprocess.TimeoutExpired:
            evidence = {"phase": "error", "message": "A execução excedeu o tempo do ensaio."}
        except (OSError, RuntimeError, ValueError) as exc:
            evidence = {"phase": "error", "message": str(exc)}
        with lock:
            result.update(evidence)

    @app.get("/demo/post-incident", response_class=HTMLResponse)
    def page():
        return PAGE

    @app.get("/api/demo/post-incident")
    def state():
        with lock:
            return {**result, "rehearsal": rehearsal}

    @app.post("/api/demo/post-incident/{step}")
    def advance(step: str, request: Request):
        if request.headers.get("X-Noid-Demo") != "synthetic":
            raise HTTPException(403, "Requisição fora do painel de demo.")
        if step == "replay":
            with lock:
                if result["phase"] != "idle":
                    raise HTTPException(409, "Etapa indisponível no estado atual.")
                result["phase"] = "triaging"
            try:
                triage = classify_gateway()
                engine = make_engine("sqlite://")
                try:
                    init_db(engine)
                    with engine.begin() as connection:
                        connector = SimConnector(connection)
                        rule = connector.apply(TARGET, SEGMENT, "quarantine",
                                               "noid:synthetic-demo", None)
                        target = connector.query(TARGET, SEGMENT)
                        if not any(item["rule_id"] == rule for item in target):
                            raise HTTPException(409, "O alvo não consta no filtro simulado.")
                        if connector.query(NEIGHBOR, SEGMENT):
                            raise HTTPException(409, "O vizinho consta no filtro simulado.")
                finally:
                    engine.dispose()
            except Exception:
                with lock:
                    result["phase"] = "idle"
                raise
            with lock:
                result.update(phase="contained", triage=triage)
                return dict(result)
        with lock:
            phase = result["phase"]
            if step == "devin" and phase in {"contained", "error"}:
                result.pop("message", None)
                result["phase"] = "running"
                # One job per demo process. The HTTP request returns while Devin runs.
                executor = ThreadPoolExecutor(max_workers=1)
                executor.submit(work)
                executor.shutdown(wait=False)
            elif step == "reset" and phase in {"contained", "ready", "error"}:
                result.clear()
                result["phase"] = "idle"
            else:
                raise HTTPException(409, "Etapa indisponível no estado atual.")
            return dict(result)

    return True


PAGE = r"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Noid · Correção pós-incidente</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f1f4f6;color:#142735;font:16px system-ui,sans-serif}
main{max-width:920px;margin:auto;padding:32px 20px 64px}a{color:#125b78}h1{font-size:clamp(30px,6vw,52px);line-height:1.08;margin:12px 0}
h2{margin:0 0 8px;font-size:21px}h3{margin:20px 0 8px;font-size:16px}p{line-height:1.5;margin:8px 0}
section{background:white;border:1px solid #cdd9df;border-left:4px solid #7a9bab;padding:20px;margin-top:14px}
button{font:inherit;font-weight:650;background:#164f65;color:white;border:0;padding:10px 15px;border-radius:5px;margin-top:12px;cursor:pointer}
button:disabled{opacity:.55;cursor:wait}button:focus-visible,a:focus-visible,summary:focus-visible{outline:3px solid #a8510b;outline-offset:3px}
pre{overflow:auto;padding:12px;background:#eaf0f3;color:#17394b;font-size:13px}summary{cursor:pointer}
#message{color:#873520}strong{color:#136047}[hidden]{display:none!important}
</style></head><body><main>
<a href="/">Painel do Noid</a>
<h1>Do alerta à correção</h1>
<p>Caso sintético · Gateway 17 · O perfil de fábrica ativou o diagnóstico por engano.</p>
<button id="replay" type="button">Reproduzir incidente</button>
<section><h2>Jev · Triagem</h2>
<p id="triage">Aguardando reprodução do caso.</p></section>
<section><h2>Noid · Contenção simulada</h2>
<p id="containment">Aguardando triagem.</p></section>
<section><h2>Devin · Correção</h2>
<p id="status" role="status">Aguardando contenção.</p>
<details id="context" hidden><summary>Ver contexto enviado ao Devin</summary>
<p>Gateway 17 sintético. O diagnóstico ficou ativo após atualizar o perfil de fábrica.
Corrigir o padrão em <code>gateway.json</code> e preservar o teste de regressão.</p></details>
<button id="devin" type="button" hidden>Preparar correção com Devin</button>
<div id="live" hidden></div>
<div id="rehearsal" hidden></div>
</section>
<p id="message" role="alert"></p>
<button id="reset" type="button" hidden>Reiniciar demo</button>
</main><script>
const byId = id => document.getElementById(id);
const api = "/api/demo/post-incident";
let busy = false;
let timer;
function evidence(id, label, data) {
  const pane = byId(id);
  if (pane.dataset.rendered) return;
  pane.dataset.rendered = "true";
  const heading = document.createElement("h3");
  heading.textContent = label;
  pane.append(heading);
  if (id === "rehearsal" && /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/pull\/\d+$/.test(data.pr)) {
    const link = document.createElement("a");
    link.href = data.pr;
    link.textContent = "Abrir PR de correção no GitHub";
    pane.append(link);
  }
  for (const [title, content] of [["Diff da configuração", data.diff],
                                  ["Antes · teste falhou", data.before],
                                  ["Depois · teste passou", data.after]]) {
    const details = document.createElement("details");
    details.open = true;
    const summary = document.createElement("summary");
    const output = document.createElement("pre");
    summary.textContent = title;
    output.textContent = content;
    details.append(summary, output);
    pane.append(details);
  }
}
function render(data) {
  const { phase, rehearsal, triage } = data;
  const triaging = phase === "triaging";
  const contained = Boolean(triage);
  byId("replay").hidden = contained || triaging;
  byId("reset").hidden = !contained || phase === "running";
  const categories = { normal: "Tráfego normal", unexpected_diagnostics: "Diagnóstico inesperado" };
  const score = triage?.source === "live"
    ? new Intl.NumberFormat("pt-BR", {style: "percent", maximumFractionDigits: 1}).format(triage.score)
    : "";
  byId("triage").textContent = triaging ? "Consultando o Simple Jev…"
    : triage?.source === "live"
      ? `Simple Jev ao vivo · ${categories[triage.category]} · Escore de anomalia ${score} · Gateway 17`
      : triage?.source === "replay"
        ? `Replay da demo · Diagnóstico inesperado no gateway 17 (${triage.reason}).`
        : "Aguardando reprodução do caso.";
  byId("containment").textContent = contained
    ? "Filtro simulado verificado · gateway-17 contido; gateway-18 fora do filtro."
    : "Aguardando triagem.";
  byId("context").hidden = !contained;
  byId("devin").hidden = !["contained", "error"].includes(phase);
  byId("status").textContent = ({
    idle: "Aguardando contenção.", triaging: "Aguardando contenção.", contained: "Contido · correção pendente.",
    running: "Devin CLI em execução ao vivo.", ready: "Correção local validada · pronta para revisão.",
    error: data.message
  })[phase];
  const live = byId("live");
  live.hidden = phase !== "ready";
  if (phase === "ready") evidence("live", "Resultado desta execução", data);
  else { live.replaceChildren(); delete live.dataset.rendered; }
  byId("rehearsal").hidden = !contained || !rehearsal;
  if (contained && rehearsal) evidence("rehearsal", "PR e testes do ensaio anterior", rehearsal);
  if (phase === "running" || triaging) timer = setTimeout(() => refresh(), 1800);
}
async function refresh(step) {
  if (busy) return;
  clearTimeout(timer);
  busy = true;
  const buttons = [...document.querySelectorAll("button")];
  buttons.forEach(button => button.disabled = true);
  try {
    if (step) {
      if (step === "replay") render({phase: "triaging"});
      const response = await fetch(api + "/" + step, {
        method: "POST", headers: {"X-Noid-Demo": "synthetic"}
      });
      if (!response.ok) throw new Error("Etapa indisponível. Atualizando o painel.");
    }
    const response = await fetch(api, {cache: "no-store"});
    if (!response.ok) throw new Error("Não foi possível ler o estado da demo.");
    byId("message").textContent = "";
    render(await response.json());
  } catch (error) {
    byId("message").textContent = error.message;
    timer = setTimeout(() => refresh(), 2500);
  } finally {
    busy = false;
    buttons.forEach(button => button.disabled = false);
  }
}
for (const step of ["replay", "devin", "reset"]) byId(step).onclick = () => refresh(step);
refresh();
</script></body></html>"""
