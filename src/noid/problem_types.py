"""Ticket classification shared by the inbox and its filter menu."""
from enum import StrEnum

from .detect import DETECTORS


class ProblemType(StrEnum):
    PORT_SCAN = "port_scan_interno"
    SMB_SPREAD = "movimento_lateral_smb"
    SMB_WRITE = "ransomware_smb"
    DDOS = "ddos_participacao"
    EXFIL = "exfiltracao_dados"
    BEACON = "beaconing_c2"
    MIRAI = "botnet_c2_mirai"
    DNS_TUNNEL = "dns_tunneling"
    MINING = "cryptomining"
    SSH = "brute_force_ssh"
    COUNTRY = "comunicacao_pais_incomum"
    BANK_MICRODEBIT = "debito_1c_massivo"
    IRC = "irc_suspeito"
    TOR = "relay_tor"
    ANON = "anonimizador"
    MODBUS = "modbus_externo"
    BOTNET = "contato_botnet"
    DNS_BURST = "pico_nxdomain"
    DESTINATION = "destino_sinalizado"
    SCHEDULE = "fora_do_horario"
    IDENTITY = "origem_desconhecida"
    DEMO = "alerta_sintetico"
    OTHER = "outro"


LABELS = {
    ProblemType.PORT_SCAN: "Varredura de portas", ProblemType.SMB_SPREAD: "Movimento lateral SMB",
    ProblemType.SMB_WRITE: "Possível ransomware SMB", ProblemType.DDOS: "Participação em DDoS",
    ProblemType.EXFIL: "Exfiltração de dados", ProblemType.BEACON: "Contato periódico com C2",
    ProblemType.MIRAI: "Padrão Mirai", ProblemType.DNS_TUNNEL: "Túnel DNS",
    ProblemType.MINING: "Mineração de criptomoeda", ProblemType.SSH: "Força bruta SSH",
    ProblemType.COUNTRY: "Destino em país incomum", ProblemType.IRC: "IRC suspeito",
    ProblemType.TOR: "Tráfego Tor", ProblemType.ANON: "Uso de anonimizador",
    ProblemType.MODBUS: "Modbus externo", ProblemType.BOTNET: "Contato com botnet",
    ProblemType.DNS_BURST: "Pico de respostas NXDOMAIN", ProblemType.DESTINATION: "Destino sinalizado",
    ProblemType.SCHEDULE: "Conexão fora do horário", ProblemType.IDENTITY: "Origem sem identidade",
    ProblemType.BANK_MICRODEBIT: "Microdébitos em massa",
    ProblemType.DEMO: "Alerta sintético", ProblemType.OTHER: "Outras assinaturas",
}
BY_ID = {str(key): ProblemType(kind) for key, (_, kind) in DETECTORS.items()}
BY_ID.update({
    "2027001": ProblemType.BEACON, "2027100": ProblemType.IRC, "2027200": ProblemType.TOR,
    "2027201": ProblemType.ANON, "2027300": ProblemType.MODBUS, "2027400": ProblemType.BOTNET,
    "2027500": ProblemType.DNS_BURST, "2099001": ProblemType.DEMO,
})
BY_NAME = {
    "Noid lab: destino sinalizado": ProblemType.DESTINATION,
    "Conexão fora do horário previsto": ProblemType.SCHEDULE,
    "Origem sem registro de identidade": ProblemType.IDENTITY,
}


def classify(signature_id, signature):
    return BY_ID.get(str(signature_id), BY_NAME.get(signature, ProblemType.OTHER))
