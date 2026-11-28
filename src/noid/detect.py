"""Detectores de fluxo: janelas deslizantes sobre a tabela `flows`.

Cada detector emite alertas no formato EVE que o pipeline ja entende
(`insert_eve_alert`), entao correlacao, triagem, aprovacao e contencao
funcionam sem codigo novo. As janelas sao alinhadas ao epoch para que
reprocessar o mesmo periodo gere as mesmas chaves de dedup.

O ator de um fluxo e o `src_ip`. Para `direction=entrada` (ex.: brute
force), o src e o atacante externo e o dispositivo esta no `dst_ip` —
a identidade do atacante nao resolve para um ativo e o incidente vai
para revisao, que e o comportamento correto.
"""

from __future__ import annotations

import json
import math
import statistics
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import ip_address

from sqlalchemy import select
from sqlalchemy.engine import Connection

from .db import flows, utcnow
from .ingest import insert_eve_alert

FLOW_SOURCE = "noid-flow-detector"
WINDOW = timedelta(minutes=30)
BEACON_WINDOW = timedelta(hours=1)
MINING_PORTS = {3333, 8333, 14444, 45560}
TELNET_PORTS = {23, 2323, 7547}
BANK_LEDGER_IP = "10.90.8.20"
SEV = {"critica": 1, "alta": 1, "media": 2, "baixa": 3}

# signature_id -> (signature, tipo de anomalia do gabarito)
DETECTORS = {
    9100001: ("NOID FLOW Internal Port Scan", "port_scan_interno"),
    9100002: ("NOID FLOW SMB Lateral Spread", "movimento_lateral_smb"),
    9100003: ("NOID FLOW SMB Mass Write", "ransomware_smb"),
    9100004: ("NOID FLOW DDoS Participation", "ddos_participacao"),
    9100005: ("NOID FLOW Data Exfiltration", "exfiltracao_dados"),
    9100006: ("NOID FLOW Periodic Beacon", "beaconing_c2"),
    9100007: ("NOID FLOW IoT C2 (Mirai pattern)", "botnet_c2_mirai"),
    9100008: ("NOID FLOW DNS Tunneling", "dns_tunneling"),
    9100009: ("NOID FLOW Crypto Mining", "cryptomining"),
    9100010: ("NOID FLOW SSH Brute Force", "brute_force_ssh"),
    9100012: ("NOID BANK Mass Penny Debit Attempts", "debito_1c_massivo"),
    9100011: ("NOID FLOW Unusual Country (IoT)", "comunicacao_pais_incomum"),
}

# ASN/org com reputacao suspeita no laboratorio. Heuristica inicial —
# em producao vira feed de threat intel.
SUSPICIOUS_ASN = (
    "vps", "anon", "bulletproof", "mining", "scanner", "unknown",
    "desconhecido", "privacy", "bullet", "fastflux", "tor-",
)


def _suspicious_asn(asn_org: str | None) -> bool:
    a = (asn_org or "").lower()
    return any(k in a for k in SUSPICIOUS_ASN)


# Limiares iniciais do laboratorio; calibraveis por deploy.
THRESHOLDS = {
    "scan_pairs": 25,          # pares (dst_ip,dst_port) distintos na janela
    "smb_spread_hosts": 5,     # destinos SMB distintos
    "smb_write_bytes": 20_000_000,
    "ddos_packets": 5_000,     # pacotes num unico fluxo
    "ddos_pkts_per_s": 2_000,  # e taxa alta: exclui uploads longos
    "exfil_bytes": 300_000_000,  # bytes de saida por janela de 30min
    "beacon_min": 4,           # fluxos para o mesmo destino na janela de 1h
    "beacon_span_min": 600,    # segundos minimos entre primeiro e ultimo
    "beacon_cv": 0.5,          # coef. variacao dos intervalos
    "mirai_min_flows": 6,
    "dns_min_flows": 30,
    "dns_avg_bytes": 120,
    "brute_min_flows": 10,
    "iot_external_country_exclude": {"BR"},
}


def _is_private(ip: str) -> bool:
    try:
        return ip_address(ip).is_private
    except ValueError:
        return False


def _bucket(ts: datetime, size: timedelta) -> datetime:
    epoch = datetime(1970, 1, 1)
    delta = ts - epoch
    return epoch + timedelta(seconds=(delta.total_seconds() // size.total_seconds()) * size.total_seconds())


@dataclass
class FlowView:
    """Linha de `flows` ja com acessores usados pelos detectores."""
    id: int
    observed_at: datetime
    segment: str
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    proto: str | None
    packets: int | None
    nbytes: int | None
    duration_s: float | None
    direction: str | None
    dst_scope: str | None
    dst_country: str | None
    dst_asn_org: str | None
    is_iot: bool | None
    raw: str | None = None


def load_flow_views(conn: Connection, since: datetime | None = None,
                    until: datetime | None = None) -> list[FlowView]:
    q = select(flows).order_by(flows.c.observed_at)
    if since is not None:
        q = q.where(flows.c.observed_at >= since)
    if until is not None:
        q = q.where(flows.c.observed_at < until)
    return [FlowView(
        id=r.id, observed_at=r.observed_at, segment=r.segment,
        src_ip=r.src_ip, dst_ip=r.dst_ip, src_port=r.src_port,
        dst_port=r.dst_port, proto=r.proto, packets=r.packets,
        nbytes=r.bytes, duration_s=r.duration_s, direction=r.direction,
        dst_scope=r.dst_scope,
        dst_country=r.dst_country, dst_asn_org=r.dst_asn_org,
        is_iot=r.is_iot, raw=r.raw) for r in conn.execute(q)]


def _windows(views: list[FlowView], size: timedelta):
    """Agrupa fluxos em janelas tombadas por (src_ip, segment)."""
    groups: dict[tuple, list[FlowView]] = defaultdict(list)
    for f in views:
        groups[(f.src_ip, f.segment, _bucket(f.observed_at, size))].append(f)
    return groups


def _alert(sig_id: int, sev_key: str, f: FlowView, bucket_start: datetime,
           *, dest_ip: str, dest_port: int | None, proto: str | None,
           evidence: str, site: str = "lab") -> dict:
    signature, _ = DETECTORS[sig_id]
    return {
        "timestamp": bucket_start.isoformat() + "+00:00",
        "event_type": "alert",
        "site": site,
        "segment": f.segment,
        "src_ip": f.src_ip,
        "src_port": f.src_port,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "proto": proto,
        "flow_id": f"det-{sig_id}-{f.src_ip}-{f.segment}-"
                   f"{int(bucket_start.timestamp())}",
        "alert": {
            "gid": 9,
            "signature_id": sig_id,
            "signature": f"{signature} [{evidence}]",
            "severity": SEV[sev_key],
        },
    }


def _bank_microdebit_payload(raw: dict) -> tuple[str, int] | None:
    """Cliente e valor quando o payload carrega uma tentativa valida de 1 centavo."""
    if not isinstance(raw, dict) or raw.get("schema_version") != "noid-bank-debit-1c/v1":
        return None
    if raw.get("operation") != "debit_attempt":
        return None
    customer = raw.get("customer_id")
    amount = raw.get("amount_cents")
    if not isinstance(customer, str) or not customer:
        return None
    if isinstance(amount, bool) or not isinstance(amount, int):
        return None
    if amount != 1 or raw.get("currency") != "BRL":
        return None
    if not raw.get("status"):
        return None
    return str(customer), amount


def _bank_microdebit(f: FlowView) -> tuple[str, int] | None:
    """Cliente e valor quando o fluxo carrega uma tentativa valida de 1 centavo."""
    if (f.dst_ip, f.dst_port, f.proto) != (BANK_LEDGER_IP, 443, "TCP"):
        return None
    if not f.raw or "noid-bank-debit-1c/v1" not in f.raw:
        return None
    try:
        raw = json.loads(f.raw)
    except (TypeError, json.JSONDecodeError):
        return None
    return _bank_microdebit_payload(raw)


def detect_flows(conn: Connection, *, since: datetime | None = None,
                 until: datetime | None = None,
                 site: str = "lab") -> list[dict]:
    """Roda todos os detectores sobre os fluxos armazenados."""
    views = load_flow_views(conn, since=since, until=until)
    alerts: list[dict] = []
    t = THRESHOLDS

    # -- janelas de 30 min -------------------------------------------------
    for (src, segment, bucket), fs in _windows(views, WINDOW).items():
        rep = fs[0]
        external = [f for f in fs if f.dst_scope == "externo"]
        internal = [f for f in fs if f.dst_scope == "interno"]
        top_ext = (max(external, key=lambda f: f.nbytes or 0)
                   if external else None)

        # scan interno: muitos pares dst distintos com pacotes pequenos.
        # SMB (445) fica fora: propagacao lateral ja tem detector proprio.
        pairs = {(f.dst_ip, f.dst_port) for f in internal
                 if f.dst_port is not None and f.dst_port != 445}
        if len(pairs) >= t["scan_pairs"]:
            alerts.append(_alert(
                9100001, "alta", rep, bucket,
                dest_ip=sorted({f.dst_ip for f in internal})[0],
                dest_port=None, proto="TCP",
                evidence=f"{len(pairs)} destinos/portas em 30min"))

        smb = [f for f in internal if f.dst_port == 445]
        smb_hosts = {f.dst_ip for f in smb}
        smb_bytes = sum(f.nbytes or 0 for f in smb)
        if len(smb_hosts) >= t["smb_spread_hosts"]:
            alerts.append(_alert(
                9100002, "alta", rep, bucket,
                dest_ip=sorted(smb_hosts)[0], dest_port=445, proto="TCP",
                evidence=f"SMB para {len(smb_hosts)} hosts"))
        if smb_bytes >= t["smb_write_bytes"]:
            alerts.append(_alert(
                9100003, "critica", rep, bucket,
                dest_ip=sorted(smb_hosts)[0] if smb_hosts else None,
                dest_port=445, proto="TCP",
                evidence=f"{smb_bytes / 1e6:.0f}MB escritos via SMB"))

        # DDoS: fluxo unico de taxa altissima para um externo. Volume
        # bruto nao basta — uploads legitimos longos tambem tem muitos
        # pacotes; a rajada se distingue pela taxa de pacotes.
        for f in external:
            pps = ((f.packets or 0) / max(f.duration_s or 0, 0.001)
                   if f.duration_s is not None else 0)
            pkts = f.packets or 0
            if pps >= t["ddos_pkts_per_s"] and pkts >= t["ddos_packets"]:
                alerts.append(_alert(
                    9100004, "critica", f, bucket,
                    dest_ip=f.dst_ip, dest_port=f.dst_port, proto=f.proto,
                    evidence=f"{pkts} pacotes, {pps:.0f} pkt/s"))
                break  # um alerta por janela basta

        # exfiltracao: bytes de saida elevados para externos
        ext_bytes = sum(f.nbytes or 0 for f in external)
        if ext_bytes >= t["exfil_bytes"] and top_ext is not None:
            alerts.append(_alert(
                9100005, "critica", rep, bucket,
                dest_ip=top_ext.dst_ip, dest_port=top_ext.dst_port,
                proto=top_ext.proto,
                evidence=f"{ext_bytes / 1e6:.0f}MB para externos"))

        # DNS tunneling: muitas consultas a resolver externo
        dns = [f for f in external if f.dst_port == 53]
        if len(dns) >= t["dns_min_flows"]:
            avg_b = sum(f.nbytes or 0 for f in dns) / len(dns)
            if avg_b >= t["dns_avg_bytes"]:
                alerts.append(_alert(
                    9100008, "alta", rep, bucket,
                    dest_ip=sorted({f.dst_ip for f in dns})[0],
                    dest_port=53, proto="UDP",
                    evidence=f"{len(dns)} consultas DNS, media "
                             f"{avg_b:.0f}B"))

        # brute force SSH inbound: o ator e o src externo
        ssh_in = [f for f in fs if f.dst_port == 22
                  and f.direction == "entrada"]
        if len(ssh_in) >= t["brute_min_flows"]:
            victims = sorted({f.dst_ip for f in ssh_in})
            alerts.append(_alert(
                9100010, "alta", rep, bucket,
                dest_ip=victims[0], dest_port=22, proto="TCP",
                evidence=f"{len(ssh_in)} tentativas SSH para "
                         f"{len(victims)} alvo(s)"))

        # IoT -> C2 estilo Mirai: IoT falano com infra suspeita fora do pais
        iot_ext = [f for f in external if f.is_iot]
        asns = " ".join((f.dst_asn_org or "").lower() for f in iot_ext)
        sus_ports = {f.dst_port for f in iot_ext} & (TELNET_PORTS | MINING_PORTS)
        if len(iot_ext) >= t["mirai_min_flows"] and (
                "bulletproof" in asns or sus_ports):
            alerts.append(_alert(
                9100007, "critica", rep, bucket,
                dest_ip=top_ext.dst_ip, dest_port=top_ext.dst_port,
                proto=top_ext.proto,
                evidence="IoT com C2 externo (ASN/porta suspeita)"))

        # IoT -> pais/ASN fora da baseline: reputacao suspeita e
        # destino fora do pais de referencia
        odd = [f for f in iot_ext
               if f.dst_country and f.dst_country not in
               t["iot_external_country_exclude"]
               and _suspicious_asn(f.dst_asn_org)]
        if odd and rep.is_iot:
            alerts.append(_alert(
                9100011, "media", rep, bucket,
                dest_ip=odd[0].dst_ip, dest_port=odd[0].dst_port,
                proto=odd[0].proto,
                evidence=f"IoT contatou {odd[0].dst_country} "
                         f"({len(odd)} fluxos)"))

        # mineracao: portas de pool com sessoes longas
        mining = [f for f in external
                  if f.dst_port in MINING_PORTS
                  and (f.duration_s or 0) >= 60]
        if mining:
            f = max(mining, key=lambda x: x.nbytes or 0)
            alerts.append(_alert(
                9100009, "alta", rep, bucket,
                dest_ip=f.dst_ip, dest_port=f.dst_port, proto=f.proto,
                evidence=f"conexao de {f.duration_s:.0f}s para pool "
                         f"(porta {f.dst_port})"))

        # tentativas massivas de debito de 1 centavo: telemetria bancaria
        # sintetica carregada no formato normal de fluxos. O detector olha
        # comportamento agregado (muitos clientes distintos), nao rotulos.
        microdebits = [meta for f in fs if (meta := _bank_microdebit(f)) is not None]
        attempts = len(microdebits)
        customers = {customer for customer, _ in microdebits}
        unique_ratio = len(customers) / attempts if attempts else 0
        if (attempts >= 60
                and len(customers) >= 50
                and unique_ratio >= 0.5):
            cents = sum(amount for _, amount in microdebits)
            alerts.append(_alert(
                9100012, "critica", rep, bucket,
                dest_ip=BANK_LEDGER_IP,
                dest_port=443, proto="TCP",
                evidence=f"{attempts} tentativas, {len(customers)} clientes, "
                         f"{cents} centavos em 30min"))

    # -- beaconing: janela de 1h, mesmo destino externo -------------------
    for (src, segment, bucket), fs in _windows(views, BEACON_WINDOW).items():
        rep = fs[0]
        by_dst: dict[tuple, list[FlowView]] = defaultdict(list)
        for f in fs:
            if f.dst_scope == "externo":
                by_dst[(f.dst_ip, f.dst_port)].append(f)
        for (dip, dport), dfs in by_dst.items():
            if len(dfs) < t["beacon_min"]:
                continue
            times = sorted(f.observed_at for f in dfs)
            span = (times[-1] - times[0]).total_seconds()
            if span < t["beacon_span_min"]:
                continue
            intervals = [(b - a).total_seconds()
                         for a, b in zip(times, times[1:])]
            if not intervals:
                continue
            mean = statistics.mean(intervals)
            if mean <= 0:
                continue
            cv = statistics.pstdev(intervals) / mean
            # Periodicidade sozinha gera FP em telemetria legitima (NTP,
            # heartbeat de nuvem); exige destino de reputacao suspeita.
            if cv <= t["beacon_cv"] and _suspicious_asn(dfs[0].dst_asn_org):
                alerts.append(_alert(
                    9100006, "media", rep, bucket,
                    dest_ip=dip, dest_port=dport, proto=dfs[0].proto,
                    evidence=f"{len(dfs)} beacons a cada ~{mean:.0f}s "
                             f"(cv={cv:.2f})"))
    return alerts


def emit_alerts(conn: Connection, alerts: list[dict], *,
                enqueue: bool = False) -> dict:
    """Insere alertas detectados; opcionalmente enfileira p/ o worker."""
    from sqlalchemy.exc import IntegrityError

    from .db import event_jobs

    result = {"emitted": 0, "deduplicated": 0}
    for eve in alerts:
        try:
            with conn.begin_nested():
                obs_id = insert_eve_alert(conn, eve, exact=True,
                                          source=FLOW_SOURCE)
        except IntegrityError:
            result["deduplicated"] += 1
            continue
        result["emitted"] += 1
        if enqueue:
            conn.execute(event_jobs.insert().values(
                observation_id=obs_id))
    return result
