"""Agente de fluxo: ingestao, detectores, eval e endpoint ao vivo."""

import json
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

import noid.detect as detect
from noid.api import create_app
from noid.db import flows, incidents, observations, session
from noid.detect import detect_flows, emit_alerts
from noid.floweval import evaluate_alerts
from noid.flowio import load_flows, load_flows_file, parse_flow

T0 = datetime(2026, 11, 27, 12, 0, 0)


def _flow(src, dst, *, sport=40000, dport=443, proto="TCP", packets=10,
          nbytes=1000, duration=1.0, direction="saida", scope="externo",
          country="BR", asn="CLOUDFLARENET", iot=0, vlan=20, ts=None,
          **extra):
    row = {
        "ts_start": ts if isinstance(ts, str)
                    else (ts or T0).isoformat(),
        "src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport,
        "proto": proto, "packets": packets, "bytes": nbytes,
        "duration_s": duration, "direction": direction,
        "dst_scope": scope, "dst_country": country, "dst_asn_org": asn,
        "is_iot": iot, "vlan": vlan,
    }
    row.update(extra)
    return row


def _load(conn, rows):
    recs = [r for r in (parse_flow(d) for d in rows) if r]
    return load_flows(conn, recs)


def test_parse_flow_normalizes_csv_and_json():
    rec = parse_flow(_flow("10.0.0.1", "203.0.113.1"))
    assert rec is not None and rec.src_ip == "10.0.0.1"
    assert rec.nbytes == 1000 and rec.vlan == 20
    assert parse_flow({"foo": "bar"}) is None
    assert parse_flow(_flow("not-an-ip", "203.0.113.1")) is None


def test_load_flows_deduplicates(engine):
    with session(engine) as conn:
        rows = [_flow("10.0.0.1", "203.0.113.1", ts=T0 + timedelta(minutes=i))
                for i in range(3)]
        first = _load(conn, rows)
        second = _load(conn, rows)
        assert first["ingested"] == 3
        assert second["deduplicated"] == 3
        assert conn.execute(select(flows)).all().__len__() == 3


def test_ddos_detector_fires_on_rate_not_volume(engine):
    with session(engine) as conn:
        # flood: 30k pacotes em 4s (~7500 pkt/s)
        _load(conn, [_flow("10.0.0.5", "192.0.2.10", packets=30000,
                           duration=4.0, scope="externo")])
        # upload longo de alto volume mas baixa taxa: NAO e ddos
        _load(conn, [_flow("10.0.0.6", "192.0.2.11", packets=30000,
                           duration=600.0, scope="externo")])
        alerts = detect_flows(conn)
        ddos = [a for a in alerts if a["alert"]["signature_id"] == 9100004]
        assert len(ddos) == 1
        assert ddos[0]["src_ip"] == "10.0.0.5"


def test_scan_and_brute_force_detectors(engine):
    with session(engine) as conn:
        base = T0
        # scan: 30 portas distintas no mesmo host interno
        for i in range(30):
            _load(conn, [_flow("10.0.0.7", "10.0.0.50", dport=1000 + i,
                               scope="interno", direction="interno",
                               ts=base + timedelta(seconds=i))])
        # brute force: 12 tentativas SSH de origem externa
        for i in range(12):
            _load(conn, [_flow("198.51.100.9", "10.0.0.60", dport=22,
                               direction="entrada", scope="externo",
                               ts=base + timedelta(minutes=i))])
        alerts = detect_flows(conn)
        kinds = {a["alert"]["signature_id"] for a in alerts}
        assert 9100001 in kinds   # port scan
        assert 9100010 in kinds   # brute force
        bf = next(a for a in alerts if a["alert"]["signature_id"] == 9100010)
        assert bf["src_ip"] == "198.51.100.9"  # o atacante e o ator


def test_beacon_requires_suspicious_asn(engine):
    with session(engine) as conn:
        legit = [_flow("10.0.0.8", "203.0.113.50", dport=443,
                       asn="GOOGLE", ts=T0 + timedelta(minutes=10 * i))
                 for i in range(6)]
        evil = [_flow("10.0.0.9", "198.51.100.23", dport=443,
                      asn="AS-VPS-ANON", country="NL",
                      ts=T0 + timedelta(minutes=10 * i))
                for i in range(6)]
        _load(conn, legit + evil)
        alerts = detect_flows(conn)
        beacons = [a for a in alerts if a["alert"]["signature_id"] == 9100006]
        assert [b["src_ip"] for b in beacons] == ["10.0.0.9"]


def test_emit_alerts_feeds_pipeline(engine):
    with session(engine) as conn:
        _load(conn, [_flow("10.0.0.5", "192.0.2.10", packets=30000,
                           duration=4.0, scope="externo")])
        alerts = detect_flows(conn)
        emit = emit_alerts(conn, alerts)
        assert emit["emitted"] == 1
        again = emit_alerts(conn, alerts)
        assert again["deduplicated"] == 1
        obs = conn.execute(select(observations).where(
            observations.c.source == "noid-flow-detector")).all()
        assert len(obs) == 1


def test_evaluate_alerts_scores_gabarito():
    alerts = [
        {"src_ip": "10.0.0.5", "dest_ip": "192.0.2.10",
         "signature_id": "9100004",
         "observed_at": datetime(2026, 11, 27, 12, 0)},
        {"src_ip": "10.9.9.9", "dest_ip": "8.8.8.8",
         "signature_id": "9100004",
         "observed_at": datetime(2026, 11, 27, 13, 0)},
    ]
    gabarito = [{
        "incident_id": "INC-1", "device_name": "cam", "anomaly_type": "ddos_participacao",
        "device_ip": "10.0.0.5",
        "janela_inicio": "2026-11-27T11:00:00",
        "janela_fim": "2026-11-27T13:00:00",
    }]
    rep = evaluate_alerts(alerts, gabarito)
    assert rep.recall == 1.0
    assert rep.detection_tp == 1 and rep.detection_fp == 1
    assert rep.precision == 0.5


def test_flows_endpoint_unauthenticated(engine):
    client = TestClient(create_app(engine))
    payload = {"flows": [_flow("10.0.0.5", "192.0.2.10", packets=30000,
                               duration=4.0, scope="externo",
                               ts=T0.isoformat())]}
    r = client.post("/api/flows", json=payload)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["flows"]["ingested"] == 1
    assert body["alerts"]["emitted"] >= 1
    # reenvio identico: fluxo deduplica, alerta tambem
    r2 = client.post("/api/flows", json=payload)
    assert r2.json()["flows"]["deduplicated"] == 1


def test_flows_endpoint_bad_payload(engine):
    client = TestClient(create_app(engine))
    assert client.post("/api/flows", json={"flows": []}).status_code == 422
    r = client.post("/api/flows", json={"flows": [{"src_ip": "x"}]})
    assert r.status_code == 201
    assert r.json()["flows"]["ingested"] == 0
