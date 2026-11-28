# Dados NetFlow auditáveis — paranoIA

Dataset sintético e reprodutível (`seed=42`) para o front-end (dashboard) e o back-end (agente) do paranoIA.
Cobre 24h (27/11/2026, UTC-03:00), 55 dispositivos e 3 setores.

| Arquivo | Conteúdo |
|---|---|
| `netflow_flows.csv` | 21.142 fluxos (1 linha = 1 registro NetFlow agregado), 35 colunas |
| `devices.csv` | Inventário dos 55 dispositivos com status (OK / COMPROMETIDO) |
| `incidents.csv` | 13 incidentes injetados, ou seja, o gabarito para avaliar o agente |

Para gerar de novo: `python data_generator/generate_netflow.py --seed 42 --date 2026-11-27`
Para verificar a integridade: `python data_generator/verify_chain.py data/netflow_flows.csv`

## Dispositivos

| Setor | Qtd | Sub-rede | Tipos |
|---|---|---|---|
| banco | 20 | 10.10.0.0/16 | ATM, POS, câmera CCTV, estação, servidor core banking, HSM, impressora |
| saude | 18 | 10.20.0.0/16 | bomba de infusão, monitor de sinais vitais, PACS, tomógrafo, câmera, estação, PEP, sensor de vacinas |
| educacao | 17 | 10.30.0.0/16 | notebook, lousa digital, câmera, AP Wi-Fi, impressora, Moodle, catraca, sensor ambiental |

VLANs: `5` = servidores, `10` = estações, `20` = IoT. Coluna `is_iot`: 1 = IoT/embarcado, 0 = TI convencional.

## Colunas de `netflow_flows.csv`

**Campos NetFlow:** `flow_id`, `ts_start`, `ts_end`, `duration_s`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol` (TCP/UDP), `tcp_flags`, `packets`, `bytes`.
**Derivados (features):** `bytes_per_pkt`, `pkts_per_s`, `direction` (saida/entrada/interno), `dst_scope` (interno/externo), `dst_country`, `dst_asn_org`, `app_guess`.
**Contexto do ativo:** `sector`, `device_id`, `device_name`, `device_type`, `is_iot`, `vlan`.
**Classificação (gabarito):** `label` (0/1), `classe` (NORMAL/ANOMALIA), `anomaly_type`, `severity` (nenhuma/media/alta/critica), `risk_score` (0–100), `mitre_attack`, `evidencia` (justificativa em texto para o auditor).
**Auditoria:** `collector_id`, `prev_hash`, `record_hash`. Cada `record_hash = SHA256(prev_hash + JSON ordenado da linha)`. Se uma linha for alterada, a cadeia quebra a partir dela.

## Anomalias injetadas

| Setor | Dispositivo | Anomalia | Severidade | MITRE |
|---|---|---|---|---|
| banco | Câmera CCTV 02 (IoT) | botnet Mirai e, em seguida, participação em DDoS | crítica | T1071.001, T1498.001 |
| banco | Estação 04 | exfiltração às 23h | crítica | T1041 |
| banco | Estação 01 | movimento lateral SMB/WinRM | alta | T1021.002 |
| banco | POS 03 (IoT) | DNS tunneling | alta | T1071.004 |
| saude | Bomba de infusão 04 (IoT) | port scan interno | alta | T1046 |
| saude | Estação 02 | ransomware (escrita SMB massiva) | crítica | T1486 |
| saude | Monitor sinais vitais 03 (IoT) | comunicação com país/ASN incomum | média | T1071 |
| saude | Servidor PACS | exfiltração de imagens | crítica | T1041 |
| educacao | Notebook 04 | cryptomining (Stratum :3333) | alta | T1496 |
| educacao | Lousa digital 01 (IoT) | brute force SSH vindo de fora | alta | T1110.001 |
| educacao | Câmera CCTV 01 (IoT) | botnet Mirai | crítica | T1071.001 |
| educacao | Catraca 02 (IoT) | beaconing C2 a cada 10 min | média | T1071.001 |

IPs maliciosos usam faixas de documentação (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), então nenhum IP real é acusado.

## Para o front-end e o back-end

| Quem | Lê | Para quê |
|---|---|---|
| Dashboard: visão geral | `devices.csv` | Mapa dos 55 dispositivos por setor, com `status` e `pior_severidade` |
| Dashboard: linha do tempo | `netflow_flows.csv` (`ts_start`, `device_id`, `risk_score`, `classe`) | Gráfico de fluxos por hora e destaque das anomalias |
| Dashboard: resultado da IA | `netflow_flows_jev.csv` (`jev_verdict`, `jev_category`, `jev_p_attack`) | O que o Jev classificou e se acertou (`jev_acerto_binario`) |
| Dashboard: auditoria | `prev_hash`, `record_hash` + `data_generator/verify_chain.py` | Selo "log íntegro" e aviso de adulteração na linha exata |
| Agente (back-end) | `incidents.csv` | Gabarito para medir quantos incidentes foram detectados |

O `netflow_flows_jev.csv` só existe depois de rodar `integrations/jev/run_simple_jev.sh` ou `run_jev.sh`.

## Limitações (para levar em conta na avaliação)

- Cerca de 17% dos fluxos são anômalos, bem acima de redes reais (<1%). Isso deixa o dashboard visualmente demonstrável, mas infla métricas de precisão. Para testar o modelo, vale reamostrar NORMAL ou subir as taxas em `normal_flows`.
- As anomalias são separáveis por regras simples (porta 3333, país, flags SYN). Um modelo treinado só aqui tende a decorar assinaturas. Use `incidents.csv` como teste de detecção por dispositivo, não só por fluxo.
- O `risk_score` dos fluxos normais tem ruído leve, um pouco maior em dispositivos comprometidos, para o score não ser trivialmente binário.
