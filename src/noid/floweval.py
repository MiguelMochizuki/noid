"""Avaliacao dos detectores de fluxo contra o gabarito do dataset.

Monta um banco descartavel, cadastra os dispositivos do dataset como
ativos+bindings (segmento = vlan-<n>), ingere os fluxos, roda os
detectores e pontua os alertas emitidos contra `incidents.csv`:

- deteccao: cada incidente do gabarito precisa de um alerta do tipo
  correspondente, do dispositivo certo, com janela sobreposta;
- falsos positivos: alertas sem incidente correspondente (mesmo
  dispositivo + janela sobreposta, qualquer tipo).
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.engine import Engine

from .correlate import correlate_pending
from .db import init_db, observations, session
from .detect import DETECTORS, detect_flows, emit_alerts
from .flowio import load_flows_file

TYPE_TO_SIG = {v[1]: k for k, v in DETECTORS.items()}
MARGIN = timedelta(minutes=45)


@dataclass
class EvalRow:
    incident_id: str
    device: str
    anomaly_type: str
    detected: bool = False
    matched_alerts: int = 0


@dataclass
class EvalReport:
    incidents: list[EvalRow] = field(default_factory=list)
    alerts_total: int = 0
    alerts_matched_type: int = 0
    alerts_matched_other: int = 0
    alerts_unmatched: int = 0
    detections_total: int = 0
    detection_tp: int = 0
    detection_other: int = 0
    detection_fp: int = 0
    flows_ingested: int = 0
    alerts_emitted: int = 0

    @property
    def recall(self) -> float:
        if not self.incidents:
            return 0.0
        return sum(r.detected for r in self.incidents) / len(self.incidents)

    @property
    def precision(self) -> float:
        """Precisao por deteccao distinta (tipo, dispositivo)."""
        if not self.detections_total:
            return 0.0
        return self.detection_tp / self.detections_total


def _ts(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _internal_ip(src: str, dst: str | None,
                 device_ips: set[str] | None = None) -> str:
    """Endpoint interno do fluxo: o IP do dispositivo do dataset.

    Atacantes externos podem cair em ranges de documentacao que o
    ipaddress trata como privados, entao o gabarito de dispositivos
    tem precedencia sobre o teste de privado."""
    if device_ips:
        if src in device_ips:
            return src
        if dst in device_ips:
            return dst
    from ipaddress import ip_address
    try:
        if ip_address(src).is_private:
            return src
    except ValueError:
        pass
    return dst or src


def _alert_type(sig_id: str) -> str | None:
    try:
        return DETECTORS[int(sig_id)][1]
    except (KeyError, ValueError):
        return None


def evaluate_alerts(alert_rows, gabarito) -> EvalReport:
    """alert_rows: dicts com src_ip, dest_ip, segment, signature_id,
    observed_at. gabarito: lista de dicts do incidents.csv + ip do device.

    A precisao conta deteccoes distintas (tipo, dispositivo) — uma
    rajada de 40 alertas do mesmo tipo no mesmo ativo e um unico
    achado para o analista, nao 40."""
    device_ips = {inc["device_ip"] for inc in gabarito}

    def overlaps(inc, at):
        start, end = _ts(inc["janela_inicio"]), _ts(inc["janela_fim"])
        return start - MARGIN <= at <= end + MARGIN

    # chave de deteccao por alerta: (tipo, ip interno)
    detections = {}
    for a in alert_rows:
        kind = _alert_type(a["signature_id"])
        ip = _internal_ip(a["src_ip"], a["dest_ip"], device_ips)
        detections.setdefault((kind, ip), []).append(a)

    report = EvalReport(alerts_total=len(alert_rows),
                        detections_total=len(detections))
    for inc in gabarito:
        row = EvalRow(incident_id=inc["incident_id"], device=inc["device_name"],
                      anomaly_type=inc["anomaly_type"])
        for a in alert_rows:
            if _internal_ip(a["src_ip"], a["dest_ip"],
                            device_ips) != inc["device_ip"]:
                continue
            if not overlaps(inc, a["observed_at"]):
                continue
            if _alert_type(a["signature_id"]) == inc["anomaly_type"]:
                row.detected = True
                row.matched_alerts += 1
        report.incidents.append(row)

    tp_keys, other_keys, fp_keys = set(), set(), set()
    for (kind, ip), rows in detections.items():
        best = None
        for inc in gabarito:
            if ip != inc["device_ip"]:
                continue
            if any(overlaps(inc, a["observed_at"]) for a in rows):
                best = inc
                break
        if best is None:
            fp_keys.add((kind, ip))
        elif kind == best["anomaly_type"]:
            tp_keys.add((kind, ip))
        else:
            other_keys.add((kind, ip))
    report.detection_tp = len(tp_keys)
    report.detection_other = len(other_keys)
    report.detection_fp = len(fp_keys)
    report.alerts_matched_type = len(tp_keys)
    report.alerts_matched_other = len(other_keys)
    report.alerts_unmatched = len(fp_keys)
    return report


def run_eval(flows_path: Path, devices_path: Path,
             incidents_path: Path, engine: Engine) -> EvalReport:
    """Pipeline completo num banco descartavel; devolve o relatorio."""
    devices = {r["device_id"]: r for r in csv.DictReader(
        Path(devices_path).open())}
    gabarito = []
    for inc in csv.DictReader(Path(incidents_path).open()):
        dev = devices.get(inc["device_id"])
        if dev:
            gabarito.append({**inc, "device_ip": dev["ip"],
                             "device_name": dev["device_name"]})

    with session(engine) as conn:
        # inventario estatico: ip fixo por dispositivo, segmento = vlan
        seen_names = set()
        for dev in devices.values():
            name = dev["device_name"]
            if name in seen_names:
                name = f"{dev['device_id']} {name}"
            seen_names.add(name)
            from .db import assets, bindings
            from .ingest import parse_ts
            from sqlalchemy import select as sel
            row = conn.execute(sel(assets.c.id).where(
                assets.c.name == name)).first()
            if row is None:
                res = conn.execute(assets.insert().values(
                    name=name, asset_type=dev["device_type"],
                    criticality="high" if dev["is_iot"] == "1" else "medium",
                    protected=False, hostname=dev["device_name"]))
                asset_id = res.inserted_primary_key[0]
            else:
                asset_id = row[0]
            conn.execute(bindings.insert().values(
                asset_id=asset_id, segment=f"vlan-{dev['vlan']}",
                ip=dev["ip"], valid_from=datetime(2026, 1, 1),
                valid_to=None, source="inventory", confidence=90))

        stats = load_flows_file(conn, Path(flows_path))
        alerts = detect_flows(conn)
        emit = emit_alerts(conn, alerts)
        correlate_pending(conn)

    rows = []
    with engine.connect() as conn:
        for r in conn.execute(
                select(observations.c.src_ip, observations.c.dest_ip,
                       observations.c.segment, observations.c.signature_id,
                       observations.c.observed_at).where(
                    observations.c.source == "noid-flow-detector")):
            rows.append({"src_ip": r.src_ip, "dest_ip": r.dest_ip,
                         "segment": r.segment,
                         "signature_id": r.signature_id,
                         "observed_at": r.observed_at})
    report = evaluate_alerts(rows, gabarito)
    report.flows_ingested = stats["ingested"]
    report.alerts_emitted = emit["emitted"]
    return report


def report_markdown(report: EvalReport) -> str:
    lines = [
        "# Avalicao dos detectores de fluxo",
        "",
        f"- Fluxos ingeridos: {report.flows_ingested}",
        f"- Alertas emitidos: {report.alerts_total} "
        f"({report.alerts_emitted} novos)",
        f"- Recall (incidentes detectados): {report.recall:.0%} "
        f"({sum(r.detected for r in report.incidents)}/"
        f"{len(report.incidents)})",
        f"- Deteccoes distintas (tipo+dispositivo): "
        f"{report.detections_total} — TP {report.detection_tp} · "
        f"tipo divergente {report.detection_other} · FP "
        f"{report.detection_fp}",
        f"- Precisao (deteccoes do tipo certo): {report.precision:.0%}",
        "",
        "| Incidente | Dispositivo | Tipo | Detectado | Alertas |",
        "|---|---|---|---|---|",
    ]
    for r in report.incidents:
        lines.append(f"| {r.incident_id} | {r.device} | "
                     f"{r.anomaly_type} | "
                     f"{'sim' if r.detected else 'NAO'} | "
                     f"{r.matched_alerts} |")
    return "\n".join(lines) + "\n"
