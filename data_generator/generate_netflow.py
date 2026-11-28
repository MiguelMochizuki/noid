#!/usr/bin/env python3
"""
paranoIA — gerador de fluxos NetFlow sintéticos e auditáveis.

55 dispositivos (IoT e não-IoT) em 3 setores: banco, saude, educacao.
Janela de 24h. Cada fluxo recebe rótulo (NORMAL / ANOMALIA), tipo de
anomalia, severidade, score de risco, técnica MITRE ATT&CK, evidência
em texto e um encadeamento de hashes SHA-256 (prev_hash -> record_hash)
que torna qualquer alteração posterior detectável.

Uso:
    python generate_netflow.py --out ../data --seed 42 --date 2026-11-27
"""
import argparse
import csv
import hashlib
import ipaddress
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

TZ = timezone(timedelta(hours=-3))  # America/Fortaleza / Recife
PROTO = {6: "TCP", 17: "UDP", 1: "ICMP"}

# --------------------------------------------------------------------------
# Destinos externos (legítimos e maliciosos). Maliciosos usam faixas
# reservadas de documentação (RFC 5737) para não apontar IPs reais.
# --------------------------------------------------------------------------
EXT = {
    "dns_google": ("8.8.8.8", "US", "GOOGLE"),
    "dns_cf": ("1.1.1.1", "US", "CLOUDFLARENET"),
    "ntp_br": ("200.160.7.186", "BR", "NIC.br"),
    "m365": ("52.96.14.2", "US", "MICROSOFT-CORP"),
    "aws_sa": ("54.207.33.10", "BR", "AMAZON-02 (sa-east-1)"),
    "gcp": ("142.250.79.46", "US", "GOOGLE"),
    "rsfn_bacen": ("200.218.64.10", "BR", "BANCO CENTRAL DO BRASIL"),
    "pix_spi": ("200.218.66.20", "BR", "BANCO CENTRAL DO BRASIL"),
    "adquirente": ("189.85.12.40", "BR", "ADQUIRENTE-PAGTO"),
    "datasus": ("200.214.130.50", "BR", "MINISTERIO DA SAUDE"),
    "fabricante_med": ("34.120.55.8", "US", "GOOGLE-CLOUD (vendor)"),
    "rnp": ("200.143.193.10", "BR", "RNP"),
    "youtube": ("142.250.218.14", "US", "GOOGLE"),
    "cdn": ("151.101.1.140", "US", "FASTLY"),
    "cam_cloud": ("47.88.12.30", "SG", "ALIBABA (camera cloud)"),
    # maliciosos (TEST-NET)
    "c2_mirai": ("203.0.113.66", "RU", "AS-BULLETPROOF-HOST"),
    "c2_beacon": ("198.51.100.23", "NL", "AS-VPS-ANON"),
    "exfil": ("192.0.2.144", "CN", "AS-UNKNOWN-CLOUD"),
    "pool_xmr": ("203.0.113.200", "KP", "AS-MINING-POOL"),
    "dns_tunnel": ("198.51.100.53", "RU", "AS-BULLETPROOF-HOST"),
    "ddos_victim": ("192.0.2.10", "US", "AS-VICTIM-ISP"),
    "scanner_ext": ("198.51.100.77", "IR", "AS-SCANNER"),
}

SECTOR_NET = {"banco": "10.10", "saude": "10.20", "educacao": "10.30"}

# --------------------------------------------------------------------------
# Inventário: (tipo, is_iot, quantidade, perfil) por setor. Total = 55.
# --------------------------------------------------------------------------
INVENTORY = {
    "banco": [  # 20
        ("ATM", True, 4, "atm"),
        ("Terminal POS", True, 3, "pos"),
        ("Camera CCTV", True, 3, "camera"),
        ("Estacao de trabalho", False, 5, "workstation"),
        ("Servidor Core Banking", False, 2, "core"),
        ("HSM", False, 1, "hsm"),
        ("Impressora", True, 2, "printer"),
    ],
    "saude": [  # 18
        ("Bomba de infusao", True, 4, "infusion"),
        ("Monitor sinais vitais", True, 4, "vitals"),
        ("Servidor PACS", False, 1, "pacs"),
        ("Tomografo", True, 1, "modality"),
        ("Camera CCTV", True, 2, "camera"),
        ("Estacao de trabalho", False, 4, "workstation"),
        ("Servidor Prontuario (PEP)", False, 1, "ehr"),
        ("Sensor temperatura (vacinas)", True, 1, "sensor"),
    ],
    "educacao": [  # 17
        ("Notebook laboratorio", False, 5, "laptop"),
        ("Lousa digital", True, 2, "smartboard"),
        ("Camera CCTV", True, 2, "camera"),
        ("Access Point Wi-Fi", True, 2, "ap"),
        ("Impressora", True, 1, "printer"),
        ("Servidor Moodle", False, 1, "lms"),
        ("Catraca controle acesso", True, 2, "turnstile"),
        ("Sensor ambiental", True, 2, "sensor"),
    ],
}

# Perfis de tráfego normal: lista de (destino, dport, proto, bytes(min,max),
# pkts(min,max), dur_s(min,max), peso, app)
# destino pode ser chave de EXT, "srv:<perfil>" (servidor interno do setor)
# ou "lan" (qualquer host interno).
PROFILES = {
    "atm": [("rsfn_bacen", 443, 6, (800, 6000), (8, 40), (0.2, 3), 4, "TLS transacao"),
            ("srv:core", 8443, 6, (1200, 9000), (10, 60), (0.3, 4), 6, "API core"),
            ("ntp_br", 123, 17, (76, 76), (1, 1), (0, 0.05), 1, "NTP")],
    "pos": [("adquirente", 443, 6, (900, 4000), (8, 30), (0.2, 2), 8, "TLS adquirente"),
            ("dns_google", 53, 17, (60, 180), (1, 2), (0, 0.1), 2, "DNS")],
    "camera": [("srv:nvr", 554, 6, (200_000, 2_500_000), (200, 2000), (30, 300), 6, "RTSP"),
               ("cam_cloud", 443, 6, (2000, 30000), (10, 60), (1, 10), 1, "Cloud camera"),
               ("ntp_br", 123, 17, (76, 76), (1, 1), (0, 0.05), 1, "NTP")],
    "workstation": [("m365", 443, 6, (5_000, 800_000), (20, 900), (1, 120), 6, "Microsoft 365"),
                    ("gcp", 443, 6, (3_000, 300_000), (15, 400), (1, 60), 3, "HTTPS web"),
                    ("dns_cf", 53, 17, (60, 200), (1, 2), (0, 0.1), 3, "DNS"),
                    ("srv:core", 8443, 6, (2_000, 60_000), (10, 120), (0.5, 20), 3, "Sistema interno"),
                    ("lan", 445, 6, (1_000, 200_000), (8, 300), (0.2, 30), 1, "SMB arquivos")],
    "core": [("rsfn_bacen", 443, 6, (20_000, 2_000_000), (50, 2000), (1, 60), 4, "RSFN"),
             ("pix_spi", 443, 6, (5_000, 400_000), (20, 600), (0.5, 20), 5, "PIX SPI"),
             ("srv:hsm", 1500, 6, (500, 4000), (4, 20), (0.05, 1), 3, "HSM PKCS#11"),
             ("aws_sa", 443, 6, (10_000, 3_000_000), (30, 3000), (1, 120), 2, "Backup cloud")],
    "hsm": [("srv:core", 1500, 6, (400, 3000), (4, 16), (0.05, 1), 5, "HSM resposta"),
            ("ntp_br", 123, 17, (76, 76), (1, 1), (0, 0.05), 1, "NTP")],
    "printer": [("lan", 9100, 6, (20_000, 2_000_000), (30, 1500), (2, 60), 3, "RAW print"),
                ("ntp_br", 123, 17, (76, 76), (1, 1), (0, 0.05), 1, "NTP")],
    "infusion": [("srv:ehr", 8080, 6, (400, 3000), (4, 20), (0.1, 2), 6, "HL7 status"),
                 ("fabricante_med", 443, 6, (1000, 12000), (8, 40), (0.5, 5), 1, "Telemetria fabricante")],
    "vitals": [("srv:ehr", 2575, 6, (800, 8000), (8, 50), (0.5, 5), 8, "HL7 MLLP"),
               ("ntp_br", 123, 17, (76, 76), (1, 1), (0, 0.05), 1, "NTP")],
    "pacs": [("srv:ehr", 443, 6, (5000, 200_000), (20, 400), (0.5, 20), 3, "Integracao PEP"),
             ("aws_sa", 443, 6, (1_000_000, 40_000_000), (800, 30000), (30, 600), 1, "Backup imagens")],
    "modality": [("srv:pacs", 104, 6, (5_000_000, 120_000_000), (4000, 90000), (20, 400), 5, "DICOM C-STORE"),
                 ("fabricante_med", 443, 6, (2000, 20000), (10, 60), (1, 8), 1, "Telemetria fabricante")],
    "ehr": [("datasus", 443, 6, (5_000, 500_000), (20, 800), (1, 40), 3, "DATASUS/RNDS"),
            ("srv:pacs", 443, 6, (5000, 200_000), (20, 400), (0.5, 20), 3, "Integracao PACS"),
            ("aws_sa", 443, 6, (100_000, 8_000_000), (100, 6000), (5, 200), 1, "Backup")],
    "sensor": [("aws_sa", 8883, 6, (200, 900), (3, 10), (0.1, 1), 8, "MQTT/TLS telemetria"),
               ("ntp_br", 123, 17, (76, 76), (1, 1), (0, 0.05), 1, "NTP")],
    "laptop": [("youtube", 443, 6, (200_000, 30_000_000), (200, 22000), (10, 900), 3, "Video"),
               ("rnp", 443, 6, (5_000, 500_000), (20, 600), (1, 60), 3, "RNP/Periodicos"),
               ("srv:lms", 443, 6, (5_000, 900_000), (20, 900), (1, 120), 5, "Moodle"),
               ("dns_google", 53, 17, (60, 200), (1, 2), (0, 0.1), 3, "DNS"),
               ("cdn", 443, 6, (10_000, 2_000_000), (20, 1500), (1, 60), 2, "CDN")],
    "smartboard": [("youtube", 443, 6, (500_000, 50_000_000), (500, 35000), (30, 1200), 4, "Video aula"),
                   ("srv:lms", 443, 6, (5_000, 300_000), (20, 300), (1, 60), 3, "Moodle")],
    "ap": [("srv:lms", 1812, 17, (300, 1500), (2, 6), (0.05, 0.5), 5, "RADIUS"),
           ("ntp_br", 123, 17, (76, 76), (1, 1), (0, 0.05), 1, "NTP")],
    "lms": [("rnp", 443, 6, (10_000, 2_000_000), (30, 1500), (1, 60), 3, "Federacao CAFe"),
            ("aws_sa", 443, 6, (200_000, 20_000_000), (200, 15000), (10, 300), 1, "Backup")],
    "turnstile": [("srv:lms", 8080, 6, (300, 1500), (3, 10), (0.05, 0.5), 8, "API acesso")],
}
SERVER_PROFILES = {"core", "hsm", "pacs", "ehr", "lms"}

# Horas de atividade (peso relativo por hora) por perfil de setor
def hourly_weight(sector, profile, hour):
    always_on = {"core", "hsm", "camera", "vitals", "infusion", "sensor", "ehr", "pacs", "ap", "lms"}
    if profile in always_on:
        return 1.0 if sector == "saude" else (0.6 if hour < 7 or hour > 21 else 1.0)
    if sector == "banco":
        if profile in ("atm",):
            return 1.0 if 6 <= hour <= 22 else 0.05
        return 1.0 if 9 <= hour <= 17 else (0.3 if 8 <= hour <= 19 else 0.02)
    if sector == "saude":
        return 1.0 if 7 <= hour <= 19 else 0.4
    if sector == "educacao":
        return 1.0 if 7 <= hour <= 22 else 0.02
    return 1.0

# --------------------------------------------------------------------------
# Cenários de anomalia (dispositivo-alvo é escolhido pelo tipo/setor).
# --------------------------------------------------------------------------
SCENARIOS = [
    # setor, tipo de dispositivo, anomalia, janela (h_ini, h_fim)
    ("banco", "Camera CCTV", "botnet_c2_mirai", (2, 6)),
    ("banco", "Camera CCTV", "ddos_participacao", (3, 4)),
    ("banco", "Estacao de trabalho", "exfiltracao_dados", (23, 24)),
    ("banco", "Estacao de trabalho", "movimento_lateral_smb", (14, 16)),
    ("banco", "Terminal POS", "dns_tunneling", (10, 12)),
    ("saude", "Bomba de infusao", "port_scan_interno", (1, 2)),
    ("saude", "Estacao de trabalho", "ransomware_smb", (3, 5)),
    ("saude", "Monitor sinais vitais", "comunicacao_pais_incomum", (8, 18)),
    ("saude", "Servidor PACS", "exfiltracao_dados", (2, 4)),
    ("educacao", "Notebook laboratorio", "cryptomining", (0, 24)),
    ("educacao", "Lousa digital", "brute_force_ssh", (20, 23)),
    ("educacao", "Camera CCTV", "botnet_c2_mirai", (0, 24)),
    ("educacao", "Catraca controle acesso", "beaconing_c2", (0, 24)),
]

ANOMALY_META = {
    "botnet_c2_mirai": ("critica", "T1071.001 / T1584.005", "Telnet/C2 para host bulletproof; padrao Mirai em IoT"),
    "ddos_participacao": ("critica", "T1498.001", "Rajada SYN de alto pps para alvo externo unico"),
    "exfiltracao_dados": ("critica", "T1041", "Upload volumoso fora do horario para destino nunca visto"),
    "movimento_lateral_smb": ("alta", "T1021.002", "Conexoes SMB para muitos hosts internos em curto intervalo"),
    "dns_tunneling": ("alta", "T1071.004", "Consultas DNS longas e frequentes para resolver externo nao corporativo"),
    "port_scan_interno": ("alta", "T1046", "Dispositivo medico varrendo portas na LAN (SYN sem resposta)"),
    "ransomware_smb": ("critica", "T1486 / T1021.002", "Escrita SMB massiva em compartilhamentos de varios hosts"),
    "comunicacao_pais_incomum": ("media", "T1071", "IoT medico comunicando com ASN/pais fora da baseline"),
    "cryptomining": ("alta", "T1496", "Conexao persistente para pool Stratum (3333)"),
    "brute_force_ssh": ("alta", "T1110.001", "Tentativas SSH repetidas de origem externa com sessoes curtas"),
    "beaconing_c2": ("media", "T1071.001 / T1029", "Beacon HTTPS periodico (jitter baixo) para VPS anonima"),
}
SEV_BASE = {"baixa": 25, "media": 50, "alta": 72, "critica": 88}


class Device:
    def __init__(self, idx, sector, dtype, is_iot, profile, n_in_type):
        self.sector, self.dtype, self.is_iot, self.profile = sector, dtype, is_iot, profile
        self.device_id = f"{sector[:3].upper()}-{idx:03d}"
        self.name = f"{dtype} {n_in_type:02d}"
        self.ip = None
        self.mac = None
        self.firmware = None


def build_inventory(rng):
    devices, idx = [], 1
    for sector, items in INVENTORY.items():
        host = 10
        for dtype, is_iot, qty, profile in items:
            for k in range(1, qty + 1):
                d = Device(idx, sector, dtype, is_iot, profile, k)
                vlan = 20 if is_iot else (10 if profile not in SERVER_PROFILES else 5)
                d.ip = f"{SECTOR_NET[sector]}.{vlan}.{host}"
                d.mac = "02:%02x:%02x:%02x:%02x:%02x" % tuple(rng.randrange(256) for _ in range(5))
                d.firmware = f"v{rng.randint(1,6)}.{rng.randint(0,9)}.{rng.randint(0,20)}"
                d.vlan = vlan
                devices.append(d)
                host += 1
                idx += 1
    assert len(devices) == 55, len(devices)
    return devices


def resolve_dst(rng, dev, key, devices):
    """Devolve (ip, pais, asn_org, escopo)."""
    if key in EXT:
        ip, cc, org = EXT[key]
        return ip, cc, org, "externo"
    sector_devs = [d for d in devices if d.sector == dev.sector and d is not dev]
    if key == "lan":
        t = rng.choice(sector_devs)
        return t.ip, "BR", "LAN", "interno"
    prof = key.split(":", 1)[1]
    if prof == "nvr":
        return f"{SECTOR_NET[dev.sector]}.5.250", "BR", "LAN (NVR)", "interno"
    cands = [d for d in sector_devs if d.profile == prof]
    if not cands:  # ex.: camera de educação sem servidor -> usa servidor do setor
        cands = [d for d in sector_devs if d.profile in SERVER_PROFILES] or sector_devs
    t = rng.choice(cands)
    return t.ip, "BR", "LAN", "interno"


def tcp_flags_for(proto, kind="normal"):
    if proto != 6:
        return ""
    return {"normal": "SYN,ACK,PSH,FIN", "syn": "SYN", "rst": "SYN,RST", "long": "SYN,ACK,PSH"}[kind]


def make_flow(rng, dev, ts, dst, dport, proto, nbytes, npkts, dur, app, flags=None,
              sport=None, src_override=None, direction=None):
    ip, cc, org, scope = dst
    src_ip = src_override or dev.ip
    if direction is None:
        direction = "saida" if scope == "externo" else "interno"
    return {
        "ts_start": ts,
        "duration_s": round(dur, 3),
        "sector": dev.sector,
        "device_id": dev.device_id,
        "device_name": dev.name,
        "device_type": dev.dtype,
        "is_iot": int(dev.is_iot),
        "vlan": dev.vlan,
        "src_ip": src_ip,
        "src_port": sport if sport is not None else rng.randint(32768, 60999),
        "dst_ip": ip,
        "dst_port": dport,
        "protocol": PROTO[proto],
        "tcp_flags": flags if flags is not None else tcp_flags_for(proto),
        "packets": int(npkts),
        "bytes": int(nbytes),
        "direction": direction,
        "dst_scope": scope,
        "dst_country": cc,
        "dst_asn_org": org,
        "app_guess": app,
    }


def normal_flows(rng, dev, devices, day0):
    prof = PROFILES[dev.profile]
    weights = [p[6] for p in prof]
    base_rate = {"camera": 14, "workstation": 30, "laptop": 28, "core": 40, "atm": 18, "pos": 22,
                 "vitals": 20, "infusion": 12, "sensor": 12, "turnstile": 16, "ap": 14,
                 "lms": 18, "ehr": 18, "pacs": 8, "modality": 3, "hsm": 20,
                 "printer": 3, "smartboard": 5}.get(dev.profile, 10)  # fluxos/hora em pico
    out = []
    for h in range(24):
        lam = base_rate * hourly_weight(dev.sector, dev.profile, h)
        n = max(0, int(rng.gauss(lam, lam ** 0.5)))
        for _ in range(n):
            ts = day0 + timedelta(hours=h, seconds=rng.uniform(0, 3600))
            p = rng.choices(prof, weights=weights)[0]
            key, dport, proto, br, pr, drn, _, app = p
            nbytes = int(rng.uniform(*br))
            npkts = max(1, int(rng.uniform(*pr)))
            dur = rng.uniform(*drn)
            out.append(make_flow(rng, dev, ts, resolve_dst(rng, dev, key, devices),
                                 dport, proto, nbytes, npkts, dur, app))
    return out


def anomaly_flows(rng, dev, devices, day0, kind, window):
    h0, h1 = window
    t0 = day0 + timedelta(hours=h0)
    span = (h1 - h0) * 3600
    sector_hosts = [d for d in devices if d.sector == dev.sector and d is not dev]
    out = []

    def rt(): return t0 + timedelta(seconds=rng.uniform(0, span))

    if kind == "botnet_c2_mirai":
        for _ in range(rng.randint(80, 140)):
            out.append(make_flow(rng, dev, rt(), resolve_dst(rng, dev, "c2_mirai", devices),
                                 rng.choice([23, 2323, 48101]), 6, rng.randint(300, 2500),
                                 rng.randint(5, 25), rng.uniform(0.5, 20), "Telnet/C2"))
        for _ in range(rng.randint(150, 250)):  # varredura telnet aleatória na internet
            fake = f"{rng.randint(11,223)}.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}"
            out.append(make_flow(rng, dev, rt(), (fake, "??", "DESCONHECIDO", "externo"),
                                 23, 6, 60, 1, 0.0, "Scan Telnet", flags="SYN"))
    elif kind == "ddos_participacao":
        for _ in range(rng.randint(300, 450)):
            npk = rng.randint(5_000, 40_000)
            out.append(make_flow(rng, dev, rt(), resolve_dst(rng, dev, "ddos_victim", devices),
                                 rng.choice([80, 443]), 6, npk * 60, npk, rng.uniform(1, 10),
                                 "SYN flood", flags="SYN"))
    elif kind == "exfiltracao_dados":
        for _ in range(rng.randint(20, 40)):
            nb = rng.randint(80_000_000, 600_000_000)
            out.append(make_flow(rng, dev, rt(), resolve_dst(rng, dev, "exfil", devices),
                                 rng.choice([443, 8443, 21]), 6, nb, nb // 1300,
                                 rng.uniform(120, 1800), "Upload desconhecido", flags="SYN,ACK,PSH"))
    elif kind in ("movimento_lateral_smb", "ransomware_smb"):
        n = rng.randint(250, 400) if kind == "ransomware_smb" else rng.randint(120, 200)
        for _ in range(n):
            t = rng.choice(sector_hosts)
            big = kind == "ransomware_smb"
            nb = rng.randint(2_000_000, 60_000_000) if big else rng.randint(400, 5000)
            out.append(make_flow(rng, dev, rt(), (t.ip, "BR", "LAN", "interno"),
                                 rng.choice([445, 139]) if big else rng.choice([445, 135, 5985]), 6,
                                 nb, max(4, nb // 1400), rng.uniform(0.1, 60),
                                 "SMB escrita massiva" if big else "SMB/WinRM lateral",
                                 flags="SYN,ACK,PSH" if big else rng.choice(["SYN,RST", "SYN,ACK,PSH,FIN"])))
    elif kind == "dns_tunneling":
        for _ in range(rng.randint(400, 600)):
            out.append(make_flow(rng, dev, rt(), resolve_dst(rng, dev, "dns_tunnel", devices),
                                 53, 17, rng.randint(220, 512), rng.randint(1, 2),
                                 rng.uniform(0, 0.2), "DNS TXT longo"))
    elif kind == "port_scan_interno":
        for port in rng.sample(range(1, 10000), 450):
            t = rng.choice(sector_hosts)
            out.append(make_flow(rng, dev, rt(), (t.ip, "BR", "LAN", "interno"), port, 6,
                                 44, 1, 0.0, "Port scan", flags="SYN"))
    elif kind == "comunicacao_pais_incomum":
        for _ in range(rng.randint(40, 70)):
            out.append(make_flow(rng, dev, rt(), resolve_dst(rng, dev, "c2_beacon", devices),
                                 443, 6, rng.randint(2_000, 40_000), rng.randint(10, 60),
                                 rng.uniform(1, 15), "HTTPS desconhecido"))
    elif kind == "cryptomining":
        t = t0
        while t < t0 + timedelta(seconds=span):
            out.append(make_flow(rng, dev, t, resolve_dst(rng, dev, "pool_xmr", devices),
                                 3333, 6, rng.randint(15_000, 60_000), rng.randint(120, 400),
                                 rng.uniform(280, 300), "Stratum mining", flags="SYN,ACK,PSH"))
            t += timedelta(seconds=300)
    elif kind == "brute_force_ssh":
        for _ in range(rng.randint(500, 800)):
            ip, cc, org = EXT["scanner_ext"]
            f = make_flow(rng, dev, rt(), (dev.ip, "BR", "LAN", "interno"), 22, 6,
                          rng.randint(2000, 4500), rng.randint(12, 25), rng.uniform(1, 4),
                          "SSH falha auth", src_override=ip, direction="entrada")
            f["dst_country"], f["dst_asn_org"], f["dst_scope"] = cc, org, "externo"  # contraparte
            out.append(f)
    elif kind == "beaconing_c2":
        t = t0 + timedelta(seconds=rng.uniform(0, 60))
        while t < t0 + timedelta(seconds=span):
            out.append(make_flow(rng, dev, t, resolve_dst(rng, dev, "c2_beacon", devices),
                                 443, 6, rng.randint(900, 1100), rng.randint(8, 10),
                                 rng.uniform(0.3, 0.6), "HTTPS beacon"))
            t += timedelta(seconds=600 + rng.uniform(-15, 15))  # 10 min, jitter baixo
    for f in out:
        f["_anomaly"] = kind
    return out


def finalize(rng, flows, compromised):
    flows.sort(key=lambda f: f["ts_start"])
    prev = "0" * 64
    rows = []
    for i, f in enumerate(flows, 1):
        kind = f.pop("_anomaly", None)
        dur = f["duration_s"]
        f["flow_id"] = f"FL-{i:07d}"
        f["ts_end"] = f["ts_start"] + timedelta(seconds=dur)
        f["bytes_per_pkt"] = round(f["bytes"] / max(1, f["packets"]), 1)
        f["pkts_per_s"] = round(f["packets"] / dur, 2) if dur > 0 else float(f["packets"])
        if kind:
            sev, mitre, evid = ANOMALY_META[kind]
            f.update(label=1, classe="ANOMALIA", anomaly_type=kind, severity=sev,
                     risk_score=min(100, SEV_BASE[sev] + rng.randint(-6, 10)),
                     mitre_attack=mitre, evidencia=evid)
        else:
            # leve ruído de risco em dispositivos comprometidos (contexto)
            base = rng.randint(2, 18) + (8 if f["device_id"] in compromised else 0)
            f.update(label=0, classe="NORMAL", anomaly_type="", severity="nenhuma",
                     risk_score=base, mitre_attack="", evidencia="")
        f["collector_id"] = f"paranoia-col-{f['sector']}"
        f["ts_start"] = f["ts_start"].isoformat(timespec="milliseconds")
        f["ts_end"] = f["ts_end"].isoformat(timespec="milliseconds")
        f["prev_hash"] = prev
        payload = json.dumps({k: f[k] for k in COLUMNS if k not in ("prev_hash", "record_hash")},
                             sort_keys=True, ensure_ascii=False, default=str)
        f["record_hash"] = hashlib.sha256((prev + payload).encode()).hexdigest()
        prev = f["record_hash"]
        rows.append(f)
    return rows


COLUMNS = ["flow_id", "ts_start", "ts_end", "duration_s", "sector", "device_id", "device_name",
           "device_type", "is_iot", "vlan", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
           "tcp_flags", "packets", "bytes", "bytes_per_pkt", "pkts_per_s", "direction",
           "dst_scope", "dst_country", "dst_asn_org", "app_guess", "label", "classe",
           "anomaly_type", "severity", "risk_score", "mitre_attack", "evidencia",
           "collector_id", "prev_hash", "record_hash"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "data"))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--date", default="2026-11-27")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    day0 = datetime.fromisoformat(a.date).replace(tzinfo=TZ)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    devices = build_inventory(rng)
    flows = []
    for d in devices:
        flows += normal_flows(rng, d, devices, day0)

    used, incidents = set(), []
    for sector, dtype, kind, window in SCENARIOS:
        cands = [d for d in devices if d.sector == sector and d.dtype == dtype]
        # reaproveita o mesmo dispositivo para cenários encadeados (ex.: Mirai + DDoS)
        prev_same = [d for d in cands if d.device_id in used and kind == "ddos_participacao"]
        dev = prev_same[0] if prev_same else rng.choice([d for d in cands if d.device_id not in used] or cands)
        used.add(dev.device_id)
        fl = anomaly_flows(rng, dev, devices, day0, kind, window)
        flows += fl
        sev, mitre, evid = ANOMALY_META[kind]
        incidents.append({
            "incident_id": f"INC-{len(incidents)+1:03d}", "sector": sector, "device_id": dev.device_id,
            "device_name": dev.name, "device_type": dev.dtype, "is_iot": int(dev.is_iot),
            "anomaly_type": kind, "severity": sev, "mitre_attack": mitre,
            "janela_inicio": (day0 + timedelta(hours=window[0])).isoformat(),
            "janela_fim": (day0 + timedelta(hours=window[1])).isoformat(),
            "n_fluxos": len(fl), "evidencia": evid,
        })

    rows = finalize(rng, flows, used)

    with open(out / "netflow_flows.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)

    sev_rank = {"nenhuma": 0, "media": 2, "alta": 3, "critica": 4}
    with open(out / "devices.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["device_id", "sector", "device_name", "device_type", "is_iot", "ip", "vlan",
                    "mac", "firmware", "status", "pior_severidade", "anomalias"])
        for d in devices:
            inc = [i for i in incidents if i["device_id"] == d.device_id]
            worst = max((i["severity"] for i in inc), key=lambda s: sev_rank[s], default="nenhuma")
            w.writerow([d.device_id, d.sector, d.name, d.dtype, int(d.is_iot), d.ip, d.vlan, d.mac,
                        d.firmware, "COMPROMETIDO" if inc else "OK", worst,
                        ";".join(i["anomaly_type"] for i in inc)])

    with open(out / "incidents.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(incidents[0].keys()))
        w.writeheader()
        w.writerows(incidents)

    n_anom = sum(r["label"] for r in rows)
    print(f"fluxos={len(rows)} anomalos={n_anom} ({100*n_anom/len(rows):.1f}%) "
          f"dispositivos={len(devices)} incidentes={len(incidents)}")
    print(f"hash final da cadeia: {rows[-1]['record_hash']}")


if __name__ == "__main__":
    main()
