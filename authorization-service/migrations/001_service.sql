BEGIN;
CREATE SCHEMA effectbind;
REVOKE ALL ON SCHEMA effectbind FROM PUBLIC;
CREATE TABLE effectbind.schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE effectbind.issuer_keys (
 key_id text PRIMARY KEY, issuer_id text NOT NULL, scope text NOT NULL, algorithm text NOT NULL CHECK(algorithm='Ed25519'),
 public_key text NOT NULL CHECK(public_key NOT LIKE '%PRIVATE%'), epoch bigint NOT NULL CHECK(epoch>0),
 status text NOT NULL CHECK(status IN ('PENDING','ACTIVE','RETIRING','REVOKED','EXPIRED')),
 not_before timestamptz NOT NULL, not_after timestamptz NOT NULL, revoked_at timestamptz, reason text,
 version integer NOT NULL DEFAULT 1 CHECK(version=1), CHECK(not_after>not_before), UNIQUE(scope,epoch)
);
CREATE UNIQUE INDEX issuer_active ON effectbind.issuer_keys(scope) WHERE status='ACTIVE';
CREATE TABLE effectbind.runtime_authorizer_epochs (
 scope text NOT NULL, epoch bigint NOT NULL CHECK(epoch>0), chain_id bigint NOT NULL, safe text NOT NULL,
 guard text NOT NULL, authorizer text NOT NULL, status text NOT NULL CHECK(status IN ('ACTIVE','RETIRING','REVOKED')),
 activated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(scope,epoch)
);
CREATE UNIQUE INDEX runtime_active ON effectbind.runtime_authorizer_epochs(scope) WHERE status='ACTIVE';
CREATE TABLE effectbind.scope_holds (scope text PRIMARY KEY, reason text NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE effectbind.authorization_requests (
 request_id uuid PRIMARY KEY, caller text NOT NULL, idempotency_key text NOT NULL,
 fingerprint text NOT NULL, scope text NOT NULL, package jsonb NOT NULL,
 state text NOT NULL CHECK(state IN ('RECEIVED','VERIFYING','VERIFIED_PASS','ISSUED','REJECTED')),
 rejection_code text, created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(caller,idempotency_key)
);
CREATE TABLE effectbind.authorization_credentials (
 credential_id text PRIMARY KEY, request_id uuid NOT NULL UNIQUE REFERENCES effectbind.authorization_requests,
 scope text NOT NULL, chain_id bigint NOT NULL, safe text NOT NULL, safe_nonce numeric(78,0) NOT NULL CHECK(safe_nonce>=0),
 safe_tx_hash text NOT NULL, key_id text NOT NULL REFERENCES effectbind.issuer_keys, runtime_epoch bigint NOT NULL,
 body jsonb NOT NULL, signature text NOT NULL, state text NOT NULL CHECK(state IN
 ('ISSUED','REGISTERING','REGISTERED','CONSUMED','FINALIZED_SUCCESS','FINALIZED_FAILURE','REVOKED','EXPIRED')),
 issued_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL, last_checked_at timestamptz NOT NULL DEFAULT '-infinity',
 FOREIGN KEY(scope,runtime_epoch) REFERENCES effectbind.runtime_authorizer_epochs(scope,epoch),
 UNIQUE(chain_id,safe,safe_nonce), UNIQUE(chain_id,safe,safe_tx_hash)
);
CREATE INDEX credential_key ON effectbind.authorization_credentials(key_id);
CREATE INDEX credential_epoch ON effectbind.authorization_credentials(scope,runtime_epoch);
CREATE INDEX credential_reconciliation ON effectbind.authorization_credentials(last_checked_at,issued_at,credential_id);
CREATE TABLE effectbind.credential_events (
 event_id uuid PRIMARY KEY, credential_id text NOT NULL REFERENCES effectbind.authorization_credentials,
 previous_state text, resulting_state text NOT NULL, actor text NOT NULL, reason text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX credential_event_lookup ON effectbind.credential_events(credential_id);
CREATE TABLE effectbind.chain_registrations (
 credential_id text PRIMARY KEY REFERENCES effectbind.authorization_credentials, chain_id bigint NOT NULL,
 safe text NOT NULL, guard text NOT NULL, tx_hash text, block_number bigint, block_hash text, log_index integer,
 status text NOT NULL CHECK(status IN ('REQUESTED','SUBMITTED','CONFIRMED','FAILED','UNCERTAIN')),
 UNIQUE(chain_id,tx_hash,log_index)
);
CREATE TABLE effectbind.chain_execution_events (
 chain_id bigint NOT NULL, tx_hash text NOT NULL, block_hash text NOT NULL, block_number bigint NOT NULL,
 log_index integer NOT NULL, credential_id text NOT NULL REFERENCES effectbind.authorization_credentials,
 safe_tx_hash text NOT NULL, success boolean NOT NULL, PRIMARY KEY(chain_id,tx_hash,log_index)
);
CREATE INDEX execution_credential ON effectbind.chain_execution_events(credential_id);
CREATE TABLE effectbind.audit_head (singleton integer PRIMARY KEY CHECK(singleton=1), sequence bigint NOT NULL, hash text NOT NULL);
INSERT INTO effectbind.audit_head VALUES(1,0,'GENESIS');
CREATE TABLE effectbind.audit_events (
 sequence bigint PRIMARY KEY, event_id uuid NOT NULL UNIQUE, version integer NOT NULL CHECK(version=1),
 previous_hash text NOT NULL, hash text NOT NULL UNIQUE, body jsonb NOT NULL
);
CREATE FUNCTION effectbind.append_only() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'APPEND_ONLY'; END $$;
CREATE TRIGGER audit_immutable BEFORE UPDATE OR DELETE ON effectbind.audit_events FOR EACH ROW EXECUTE FUNCTION effectbind.append_only();
CREATE TRIGGER credential_history_immutable BEFORE UPDATE OR DELETE ON effectbind.credential_events FOR EACH ROW EXECUTE FUNCTION effectbind.append_only();
CREATE TRIGGER execution_history_immutable BEFORE UPDATE OR DELETE ON effectbind.chain_execution_events FOR EACH ROW EXECUTE FUNCTION effectbind.append_only();
CREATE FUNCTION effectbind.credential_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.credential_id<>NEW.credential_id OR OLD.body<>NEW.body OR OLD.signature<>NEW.signature OR OLD.request_id<>NEW.request_id
 OR OLD.key_id<>NEW.key_id OR OLD.scope<>NEW.scope OR OLD.chain_id<>NEW.chain_id OR OLD.safe<>NEW.safe OR OLD.safe_nonce<>NEW.safe_nonce
 OR OLD.safe_tx_hash<>NEW.safe_tx_hash OR OLD.runtime_epoch<>NEW.runtime_epoch OR OLD.expires_at<>NEW.expires_at THEN RAISE EXCEPTION 'IMMUTABLE_CREDENTIAL'; END IF;
 IF OLD.state=NEW.state THEN RETURN NEW; END IF;
 IF NOT ((OLD.state='ISSUED' AND NEW.state IN ('REGISTERING','REVOKED','EXPIRED'))
 OR (OLD.state='REGISTERING' AND NEW.state IN ('REGISTERED','REVOKED','EXPIRED'))
 OR (OLD.state='REGISTERED' AND NEW.state IN ('CONSUMED','REVOKED','EXPIRED'))
 OR (OLD.state='CONSUMED' AND NEW.state IN ('FINALIZED_SUCCESS','FINALIZED_FAILURE'))) THEN RAISE EXCEPTION 'ILLEGAL_TRANSITION'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER credential_state_machine BEFORE UPDATE ON effectbind.authorization_credentials FOR EACH ROW EXECUTE FUNCTION effectbind.credential_transition();
CREATE FUNCTION effectbind.request_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.state=NEW.state THEN RETURN NEW; END IF;
 IF NOT ((OLD.state='RECEIVED' AND NEW.state IN ('VERIFYING','REJECTED'))
 OR (OLD.state='VERIFYING' AND NEW.state IN ('VERIFIED_PASS','REJECTED'))
 OR (OLD.state='VERIFIED_PASS' AND NEW.state IN ('ISSUED','REJECTED'))) THEN RAISE EXCEPTION 'ILLEGAL_REQUEST_TRANSITION'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER request_state_machine BEFORE UPDATE ON effectbind.authorization_requests FOR EACH ROW EXECUTE FUNCTION effectbind.request_transition();
CREATE FUNCTION effectbind.lock_audit_head() RETURNS TABLE(sequence bigint,hash text)
LANGUAGE sql SECURITY DEFINER SET search_path=effectbind,pg_temp AS $$
 SELECT h.sequence,h.hash FROM effectbind.audit_head h WHERE h.singleton=1 FOR UPDATE
$$;
REVOKE ALL ON FUNCTION effectbind.lock_audit_head() FROM PUBLIC;
CREATE FUNCTION effectbind.append_audit(p_event_id uuid,p_previous_hash text,p_hash text,p_body jsonb) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=effectbind,pg_temp AS $$
DECLARE current_head effectbind.audit_head%ROWTYPE; next_sequence bigint;
BEGIN
 SELECT * INTO current_head FROM effectbind.audit_head WHERE singleton=1 FOR UPDATE;
 IF current_head.hash<>p_previous_hash THEN RAISE EXCEPTION 'AUDIT_PREDECESSOR'; END IF;
 next_sequence:=current_head.sequence+1;
 INSERT INTO effectbind.audit_events(sequence,event_id,version,previous_hash,hash,body)
 VALUES(next_sequence,p_event_id,1,p_previous_hash,p_hash,p_body);
 UPDATE effectbind.audit_head SET sequence=next_sequence,hash=p_hash WHERE singleton=1;
 RETURN next_sequence;
END $$;
REVOKE ALL ON FUNCTION effectbind.append_audit(uuid,text,text,jsonb) FROM PUBLIC;
INSERT INTO effectbind.schema_migrations(version) VALUES(1);
DO $$ BEGIN IF NOT EXISTS(SELECT FROM pg_roles WHERE rolname='effectbind_service') THEN CREATE ROLE effectbind_service LOGIN; END IF; END $$;
GRANT USAGE ON SCHEMA effectbind TO effectbind_service;
GRANT SELECT ON ALL TABLES IN SCHEMA effectbind TO effectbind_service;
GRANT INSERT,UPDATE ON effectbind.authorization_requests,effectbind.authorization_credentials,effectbind.chain_registrations,effectbind.scope_holds TO effectbind_service;
GRANT INSERT ON effectbind.credential_events,effectbind.chain_execution_events TO effectbind_service;
GRANT EXECUTE ON FUNCTION effectbind.lock_audit_head() TO effectbind_service;
GRANT EXECUTE ON FUNCTION effectbind.append_audit(uuid,text,text,jsonb) TO effectbind_service;
COMMIT;
