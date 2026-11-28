-- Snapshot sintético da demonstração local. Importar em um banco SQLite novo.
BEGIN TRANSACTION;
CREATE TABLE action_events (
	id INTEGER NOT NULL, 
	action_id INTEGER NOT NULL, 
	at DATETIME NOT NULL, 
	event VARCHAR(60) NOT NULL, 
	detail TEXT, 
	PRIMARY KEY (id), 
	FOREIGN KEY(action_id) REFERENCES actions (id)
);
INSERT INTO "action_events" VALUES(1,1,'2026-11-28 16:07:34.888179','registered','aprovacao 1 por noid:auto-remediation');
INSERT INTO "action_events" VALUES(2,1,'2026-11-28 16:07:34.890218','applied','regra sim-c9e985641618');
INSERT INTO "action_events" VALUES(3,1,'2026-11-28 16:07:34.891314','verified','regra presente no estado consultado');
INSERT INTO "action_events" VALUES(4,2,'2026-11-28 16:07:34.911737','registered','aprovacao 2 por noid:auto-remediation');
INSERT INTO "action_events" VALUES(5,2,'2026-11-28 16:07:34.913682','blocked_conflict','outra acao ativa (1) para 10.20.30.41/iot-cam');
CREATE TABLE action_reviews (
	action_id INTEGER NOT NULL, 
	operator VARCHAR(80) NOT NULL, 
	at DATETIME NOT NULL, 
	PRIMARY KEY (action_id), 
	FOREIGN KEY(action_id) REFERENCES actions (id)
);
INSERT INTO "action_reviews" VALUES(1,'operador-demo','2026-11-28 16:07:34.899824');
CREATE TABLE actions (
	id INTEGER NOT NULL, 
	incident_id INTEGER NOT NULL, 
	approval_id INTEGER, 
	kind VARCHAR(10) NOT NULL, 
	status VARCHAR(20) NOT NULL, 
	connector_rule_id VARCHAR(80), 
	attempts INTEGER NOT NULL, 
	last_error VARCHAR(255), 
	observed_state TEXT, 
	reverts_action_id INTEGER, 
	expires_at DATETIME, 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id), 
	FOREIGN KEY(approval_id) REFERENCES approvals (id), 
	FOREIGN KEY(reverts_action_id) REFERENCES actions (id)
);
INSERT INTO "actions" VALUES(1,1,1,'contain','verified','sim-c9e985641618',1,NULL,'[{"rule_id": "sim-c9e985641618", "segment": "iot-cam", "ip": "10.20.30.41", "action": "contain", "applied_at": "2026-11-28 16:07:34.889864", "applied_by": "noid:action-1", "valid_until": "2026-11-28 16:12:34.887495", "note": "incidente 1: Noid lab: destino sinalizado"}]',NULL,'2026-11-28 16:12:34.887495','2026-11-28 16:07:34.887495','2026-11-28 16:07:34.891160');
INSERT INTO "actions" VALUES(2,2,2,'contain','blocked',NULL,0,'outra acao ativa (1) para 10.20.30.41/iot-cam',NULL,NULL,'2026-11-28 16:12:34.911114','2026-11-28 16:07:34.911114','2026-11-28 16:07:34.913318');
CREATE TABLE approvals (
	id INTEGER NOT NULL, 
	incident_id INTEGER NOT NULL, 
	operator VARCHAR(80) NOT NULL, 
	action VARCHAR(20) NOT NULL, 
	target_asset_id INTEGER NOT NULL, 
	target_ip VARCHAR(45) NOT NULL, 
	scope_segment VARCHAR(60) NOT NULL, 
	ttl_seconds INTEGER NOT NULL, 
	valid_until DATETIME NOT NULL, 
	idempotency_key VARCHAR(120) NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id), 
	FOREIGN KEY(target_asset_id) REFERENCES assets (id), 
	UNIQUE (idempotency_key)
);
INSERT INTO "approvals" VALUES(1,1,'noid:auto-remediation','contain',1,'10.20.30.41','iot-cam',300,'2026-11-28 16:12:34.887495','auto-remediation-1','2026-11-28 16:07:34.887495');
INSERT INTO "approvals" VALUES(2,2,'noid:auto-remediation','contain',1,'10.20.30.41','iot-cam',300,'2026-11-28 16:12:34.911114','auto-remediation-2','2026-11-28 16:07:34.911114');
CREATE TABLE assets (
	id INTEGER NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	asset_type VARCHAR(60) NOT NULL, 
	criticality VARCHAR(20) NOT NULL, 
	protected BOOLEAN NOT NULL, 
	mac VARCHAR(32), 
	hostname VARCHAR(120), 
	notes TEXT, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);
INSERT INTO "assets" VALUES(1,'cam-01','camera','medium',0,'02:00:5e:10:00:41','cam-01.lab',NULL);
INSERT INTO "assets" VALUES(2,'cam-02','camera','medium',0,'02:00:5e:10:00:42','cam-02.lab',NULL);
INSERT INTO "assets" VALUES(3,'cam-03','camera','medium',0,'02:00:5e:10:00:43','cam-03.lab',NULL);
INSERT INTO "assets" VALUES(4,'cam-07','camera','medium',0,'02:00:5e:10:00:47','cam-07.lab',NULL);
INSERT INTO "assets" VALUES(5,'printer-01','printer','low',0,'02:00:5e:10:00:51','printer-01.lab',NULL);
INSERT INTO "assets" VALUES(6,'ws-07','workstation','high',0,'02:00:5e:10:00:57','ws-07.lab',NULL);
INSERT INTO "assets" VALUES(7,'tablet-01','tablet','low',0,'02:00:5e:10:00:55',NULL,'inventario afirma o IP 10.20.30.55; o DHCP discorda');
INSERT INTO "assets" VALUES(8,'plc-01','controller','critical',1,'02:00:5e:16:00:10',NULL,'controlador da linha OT — nunca conter sem operacao');
CREATE TABLE audit_log (
	id INTEGER NOT NULL, 
	at DATETIME NOT NULL, 
	actor VARCHAR(80) NOT NULL, 
	event VARCHAR(60) NOT NULL, 
	entity VARCHAR(40) NOT NULL, 
	entity_id VARCHAR(60) NOT NULL, 
	detail TEXT, 
	PRIMARY KEY (id)
);
INSERT INTO "audit_log" VALUES(1,'2026-11-28 16:01:40.617198','replay','inventory_loaded','inventory','fixtures/inventory.json','8 ativos');
INSERT INTO "audit_log" VALUES(2,'2026-11-28 16:01:40.618530','replay','dhcp_loaded','dhcp','fixtures/dhcp-leases.jsonl','6 bindings');
INSERT INTO "audit_log" VALUES(3,'2026-11-28 16:07:34.885969','noid','incident_opened','incident','1','Noid lab: destino sinalizado');
INSERT INTO "audit_log" VALUES(4,'2026-11-28 16:07:34.887733','noid:auto-remediation','approved','approval','1','incidente 1, alvo 10.20.30.41/iot-cam, ttl 300s');
INSERT INTO "audit_log" VALUES(5,'2026-11-28 16:07:34.888333','noid','registered','action','1','aprovacao 1 por noid:auto-remediation');
INSERT INTO "audit_log" VALUES(6,'2026-11-28 16:07:34.890260','noid','applied','action','1','regra sim-c9e985641618');
INSERT INTO "audit_log" VALUES(7,'2026-11-28 16:07:34.891384','noid','verified','action','1','regra presente no estado consultado');
INSERT INTO "audit_log" VALUES(8,'2026-11-28 16:07:34.891601','noid','incident_contained','incident','1','acao 1');
INSERT INTO "audit_log" VALUES(9,'2026-11-28 16:07:34.891774','noid:auto-remediation','auto_remediation_evaluated','incident','1','action=1 status=verified');
INSERT INTO "audit_log" VALUES(10,'2026-11-28 16:07:34.900279','operador-demo','result_reviewed','action','1','incident=1');
INSERT INTO "audit_log" VALUES(11,'2026-11-28 16:07:34.910385','noid','incident_opened','incident','2','Noid lab: destino sinalizado');
INSERT INTO "audit_log" VALUES(12,'2026-11-28 16:07:34.911365','noid:auto-remediation','approved','approval','2','incidente 2, alvo 10.20.30.41/iot-cam, ttl 300s');
INSERT INTO "audit_log" VALUES(13,'2026-11-28 16:07:34.911853','noid','registered','action','2','aprovacao 2 por noid:auto-remediation');
INSERT INTO "audit_log" VALUES(14,'2026-11-28 16:07:34.913742','noid','blocked_conflict','action','2','outra acao ativa (1) para 10.20.30.41/iot-cam');
INSERT INTO "audit_log" VALUES(15,'2026-11-28 16:07:34.913843','noid:auto-remediation','auto_remediation_evaluated','incident','2','action=2 status=blocked');
INSERT INTO "audit_log" VALUES(16,'2026-11-28 16:07:34.918582','noid','incident_opened','incident','3','Conexão fora do horário previsto');
INSERT INTO "audit_log" VALUES(17,'2026-11-28 16:07:34.918733','noid:auto-remediation','auto_remediation_skipped','incident','3','alert outside lab policy');
INSERT INTO "audit_log" VALUES(18,'2026-11-28 16:07:34.922786','noid','incident_opened','incident','4','ativo nao identificado para este IP/segmento');
INSERT INTO "audit_log" VALUES(19,'2026-11-28 16:07:34.922923','noid:auto-remediation','auto_remediation_skipped','incident','4','alert outside lab policy');
CREATE TABLE bindings (
	id INTEGER NOT NULL, 
	asset_id INTEGER NOT NULL, 
	segment VARCHAR(60) NOT NULL, 
	ip VARCHAR(45) NOT NULL, 
	valid_from DATETIME NOT NULL, 
	valid_to DATETIME, 
	source VARCHAR(40) NOT NULL, 
	confidence INTEGER NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(asset_id) REFERENCES assets (id)
);
INSERT INTO "bindings" VALUES(1,7,'iot-cam','10.20.30.55','2026-11-28 00:00:00.000000',NULL,'inventory',70);
INSERT INTO "bindings" VALUES(2,8,'ot-line','172.16.0.10','2026-11-28 00:00:00.000000',NULL,'inventory',90);
INSERT INTO "bindings" VALUES(3,1,'iot-cam','10.20.30.41','2026-11-28 08:00:00.000000',NULL,'dhcp',60);
INSERT INTO "bindings" VALUES(4,5,'iot-cam','10.20.30.42','2026-11-28 08:00:00.000000','2026-11-28 10:00:00.000000','dhcp',60);
INSERT INTO "bindings" VALUES(5,2,'iot-cam','10.20.30.42','2026-11-28 10:05:00.000000',NULL,'dhcp',60);
INSERT INTO "bindings" VALUES(6,3,'iot-cam','10.20.30.55','2026-11-28 08:00:00.000000',NULL,'dhcp',60);
INSERT INTO "bindings" VALUES(7,4,'iot-cam','10.0.50.7','2026-11-28 08:00:00.000000',NULL,'dhcp',60);
INSERT INTO "bindings" VALUES(8,6,'corp-user','10.0.50.7','2026-11-28 08:00:00.000000',NULL,'dhcp',60);
CREATE TABLE connector_deployment (
	id INTEGER NOT NULL, 
	mode VARCHAR(90) NOT NULL, 
	PRIMARY KEY (id)
);
CREATE TABLE connector_state (
	rule_id VARCHAR(80) NOT NULL, 
	segment VARCHAR(60) NOT NULL, 
	ip VARCHAR(45) NOT NULL, 
	action VARCHAR(20) NOT NULL, 
	applied_at DATETIME NOT NULL, 
	applied_by VARCHAR(80) NOT NULL, 
	valid_until DATETIME, 
	note VARCHAR(255), 
	PRIMARY KEY (rule_id)
);
INSERT INTO "connector_state" VALUES('sim-c9e985641618','iot-cam','10.20.30.41','contain','2026-11-28 16:07:34.889864','noid:action-1','2026-11-28 16:12:34.887495','incidente 1: Noid lab: destino sinalizado');
CREATE TABLE deployment (
	id INTEGER NOT NULL, 
	site VARCHAR(60) NOT NULL, 
	PRIMARY KEY (id)
);
CREATE TABLE dhcp_receipts (
	id INTEGER NOT NULL, 
	"key" VARCHAR(64) NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE ("key")
);
CREATE TABLE event_jobs (
	observation_id INTEGER NOT NULL, 
	incident_id INTEGER, 
	completed_at DATETIME, 
	attempts INTEGER NOT NULL, 
	failed BOOLEAN NOT NULL, 
	PRIMARY KEY (observation_id), 
	FOREIGN KEY(observation_id) REFERENCES observations (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id)
);
CREATE TABLE flows (
	id INTEGER NOT NULL, 
	source VARCHAR(40) NOT NULL, 
	flow_key VARCHAR(64) NOT NULL, 
	observed_at DATETIME NOT NULL, 
	received_at DATETIME NOT NULL, 
	site VARCHAR(60) NOT NULL, 
	segment VARCHAR(60) NOT NULL, 
	src_ip VARCHAR(45) NOT NULL, 
	src_port INTEGER, 
	dst_ip VARCHAR(45) NOT NULL, 
	dst_port INTEGER, 
	proto VARCHAR(10), 
	packets INTEGER, 
	bytes BIGINT, 
	duration_s FLOAT, 
	direction VARCHAR(10), 
	dst_scope VARCHAR(10), 
	dst_country VARCHAR(8), 
	dst_asn_org VARCHAR(120), 
	is_iot BOOLEAN, 
	device_id VARCHAR(40), 
	raw TEXT, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_flow_dedup UNIQUE (source, flow_key)
);
CREATE TABLE incident_evidence (
	incident_id INTEGER NOT NULL, 
	observation_id INTEGER NOT NULL, 
	PRIMARY KEY (incident_id, observation_id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id), 
	FOREIGN KEY(observation_id) REFERENCES observations (id)
);
INSERT INTO "incident_evidence" VALUES(1,1);
INSERT INTO "incident_evidence" VALUES(2,2);
INSERT INTO "incident_evidence" VALUES(3,3);
INSERT INTO "incident_evidence" VALUES(4,4);
CREATE TABLE incidents (
	id INTEGER NOT NULL, 
	subject_key VARCHAR(120) NOT NULL, 
	asset_id INTEGER, 
	segment VARCHAR(60) NOT NULL, 
	src_ip VARCHAR(45) NOT NULL, 
	signature VARCHAR(255) NOT NULL, 
	signature_id VARCHAR(40) NOT NULL, 
	rule_version VARCHAR(20) NOT NULL, 
	status VARCHAR(20) NOT NULL, 
	needs_review BOOLEAN NOT NULL, 
	review_reason VARCHAR(255), 
	priority VARCHAR(10) NOT NULL, 
	reason TEXT NOT NULL, 
	triage_status VARCHAR(20) NOT NULL, 
	triage_json TEXT, 
	window_start DATETIME NOT NULL, 
	window_end DATETIME NOT NULL, 
	opened_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(asset_id) REFERENCES assets (id)
);
INSERT INTO "incidents" VALUES(1,'asset:1',1,'iot-cam','10.20.30.41','Noid lab: destino sinalizado','42001','rules-v1','contained',0,NULL,'medium','Noid lab: destino sinalizado: ativo cam-01 no segmento iot-cam iniciou trafego para 192.0.2.18 (1 evento na janela).','pending',NULL,'2026-11-28 14:07:34.837562','2026-11-28 14:07:34.837562','2026-11-28 16:07:34.884911');
INSERT INTO "incidents" VALUES(2,'asset:1',1,'iot-cam','10.20.30.41','Noid lab: destino sinalizado','42002','rules-v1','open',0,NULL,'medium','Noid lab: destino sinalizado: ativo cam-01 no segmento iot-cam iniciou trafego para 192.0.2.18 (1 evento na janela).','pending',NULL,'2026-11-28 16:07:34.901581','2026-11-28 16:07:34.901581','2026-11-28 16:07:34.910125');
INSERT INTO "incidents" VALUES(3,'asset:2',2,'iot-cam','10.20.30.42','Conexão fora do horário previsto','42003','rules-v1','open',0,NULL,'medium','Conexão fora do horário previsto: ativo cam-02 no segmento iot-cam iniciou trafego para 192.0.2.18 (1 evento na janela).','pending',NULL,'2026-11-28 16:05:34.914555','2026-11-28 16:05:34.914555','2026-11-28 16:07:34.918320');
INSERT INTO "incidents" VALUES(4,'unknown:iot-cam:10.20.30.77',NULL,'iot-cam','10.20.30.77','Origem sem registro de identidade','42004','rules-v1','open',1,'ativo nao identificado para este IP/segmento','medium','Origem sem registro de identidade: origem sem ativo no segmento iot-cam iniciou trafego para 192.0.2.18 (1 evento na janela).','pending',NULL,'2026-11-28 16:04:34.919239','2026-11-28 16:04:34.919239','2026-11-28 16:07:34.922688');
CREATE TABLE notification_deliveries (
	id INTEGER NOT NULL, 
	incident_id INTEGER NOT NULL, 
	channel VARCHAR(80) NOT NULL, 
	status VARCHAR(20) NOT NULL, 
	slack_ts VARCHAR(40), 
	attempts INTEGER NOT NULL, 
	claimed_at DATETIME, 
	next_attempt_at DATETIME, 
	last_error VARCHAR(120), 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_notification_incident_channel UNIQUE (incident_id, channel), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id)
);
CREATE TABLE observations (
	id INTEGER NOT NULL, 
	source VARCHAR(40) NOT NULL, 
	source_event_id VARCHAR(120) NOT NULL, 
	observed_at DATETIME NOT NULL, 
	received_at DATETIME NOT NULL, 
	site VARCHAR(60) NOT NULL, 
	segment VARCHAR(60) NOT NULL, 
	src_ip VARCHAR(45), 
	dest_ip VARCHAR(45), 
	dest_port INTEGER, 
	proto VARCHAR(10), 
	signature VARCHAR(255), 
	signature_id VARCHAR(40), 
	severity INTEGER, 
	raw TEXT, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_obs_dedup UNIQUE (source, source_event_id)
);
INSERT INTO "observations" VALUES(1,'suricata-eve','3fec7fc377fded3bb97dd7be6af1e1897f1247b1','2026-11-28 14:07:34.837562','2026-11-28 16:07:34.881322','lab','iot-cam','10.20.30.41','192.0.2.18',NULL,NULL,'Noid lab: destino sinalizado','42001',NULL,'{"alert": {"signature": "Noid lab: destino sinalizado", "signature_id": 42001}, "dest_ip": "192.0.2.18", "event_type": "alert", "flow_id": 100, "segment": "iot-cam", "src_ip": "10.20.30.41", "timestamp": "2026-11-28T14:07:34.837562+00:00"}');
INSERT INTO "observations" VALUES(2,'suricata-eve','03db761ae42be5cdfb85e37fc84491ec7795f5c5','2026-11-28 16:07:34.901581','2026-11-28 16:07:34.908708','lab','iot-cam','10.20.30.41','192.0.2.18',NULL,NULL,'Noid lab: destino sinalizado','42002',NULL,'{"alert": {"signature": "Noid lab: destino sinalizado", "signature_id": 42002}, "dest_ip": "192.0.2.18", "event_type": "alert", "flow_id": 101, "segment": "iot-cam", "src_ip": "10.20.30.41", "timestamp": "2026-11-28T16:07:34.901581+00:00"}');
INSERT INTO "observations" VALUES(3,'suricata-eve','280bc4ad1f52c85d5023d4ddcdc98af12a503cbf','2026-11-28 16:05:34.914555','2026-11-28 16:07:34.917823','lab','iot-cam','10.20.30.42','192.0.2.18',NULL,NULL,'Conexão fora do horário previsto','42003',NULL,'{"alert": {"signature": "Conex\u00e3o fora do hor\u00e1rio previsto", "signature_id": 42003}, "dest_ip": "192.0.2.18", "event_type": "alert", "flow_id": 102, "segment": "iot-cam", "src_ip": "10.20.30.42", "timestamp": "2026-11-28T16:05:34.914555+00:00"}');
INSERT INTO "observations" VALUES(4,'suricata-eve','7d1a91093698b76e0971d48b502aba26695ef5d8','2026-11-28 16:04:34.919239','2026-11-28 16:07:34.922297','lab','iot-cam','10.20.30.77','192.0.2.18',NULL,NULL,'Origem sem registro de identidade','42004',NULL,'{"alert": {"signature": "Origem sem registro de identidade", "signature_id": 42004}, "dest_ip": "192.0.2.18", "event_type": "alert", "flow_id": 103, "segment": "iot-cam", "src_ip": "10.20.30.77", "timestamp": "2026-11-28T16:04:34.919239+00:00"}');
CREATE TABLE sim_control (
	"key" VARCHAR(40) NOT NULL, 
	value VARCHAR(120) NOT NULL, 
	PRIMARY KEY ("key")
);
COMMIT;
