-- F.6.3b DESIGN ONLY. NOT TESTED ON PostgreSQL. No remote deployment.
-- A trusted server adapter must perform authenticated replay, policy checks,
-- and encryption. Clients must not have direct unrestricted DML access.
-- One transaction per event; never hold a transaction over Telegram I/O.
CREATE SCHEMA f63_candidate;
CREATE TABLE f63_candidate.head (
    scope text PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision BETWEEN 0 AND 16384),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    genesis_tag text NOT NULL CHECK (genesis_tag ~ '^[0-9a-f]{64}$'),
    CHECK (revision <> 0 OR digest = repeat('0',64))
);
CREATE TABLE f63_candidate.event (
    scope text NOT NULL REFERENCES f63_candidate.head(scope),
    revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 16384),
    previous text NOT NULL CHECK (previous ~ '^[0-9a-f]{64}$'),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    blob bytea NOT NULL CHECK (octet_length(blob) BETWEEN 28 AND 65564),
    PRIMARY KEY(scope, revision)
);
REVOKE ALL ON SCHEMA f63_candidate FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA f63_candidate FROM PUBLIC;
-- Proposed adapter transaction (parameterized by trusted adapter, not SQL text):
-- BEGIN;
-- SELECT revision,digest,genesis_tag FROM f63_candidate.head WHERE scope=$1 FOR UPDATE;
-- Match independently pinned exact revision/digest; verify scope/key genesis HMAC;
-- authenticate/replay events.
-- Read authoritative clock_timestamp(), evaluate owner/epoch, lease and policy.
-- Encrypt one canonical event with bound scope, revision and previous digest.
-- INSERT event (exactly one row); UPDATE head WHERE scope AND old revision AND
-- old digest; require exactly one affected row. Recheck clock and lease.
-- COMMIT; uncertain response must STOP; never automatically retry a send.
-- Independent pin publication and reconciliation protocol still unspecified.
-- SQL constraints alone do not enforce state machine or prevent privileged
-- rollback/tampering. Design only: no privileges granted to any client role.
