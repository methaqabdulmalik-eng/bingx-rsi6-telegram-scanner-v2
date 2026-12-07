-- Installed ONLY in a newly provisioned disposable f75_restore_<20 hex> DB.
-- Revoke CONNECT on target database from PUBLIC and application roles before
-- installing. Do not grant target write access or copy witness credentials.
CREATE SCHEMA f75_restore;
CREATE TABLE f75_restore.stage (
    scope text PRIMARY KEY,
    revision bigint NOT NULL CHECK(revision>0),
    pin text NOT NULL CHECK(pin ~ '^[0-9a-f]{64}$'),
    backup_sha text NOT NULL CHECK(backup_sha ~ '^[0-9a-f]{64}$'),
    checkpoint bytea NOT NULL CHECK(octet_length(checkpoint) BETWEEN 29 AND 67108864),
    signature text NOT NULL CHECK(signature ~ '^[0-9a-f]{128}$'),
    status text NOT NULL CHECK(status IN ('staged','verified'))
);
REVOKE ALL ON SCHEMA f75_restore FROM PUBLIC;
REVOKE ALL ON f75_restore.stage FROM PUBLIC;
REVOKE ALL ON SCHEMA f63_candidate,f73_fixture FROM f63_adapter;
REVOKE ALL ON ALL TABLES IN SCHEMA f63_candidate,f73_fixture FROM f63_adapter;
