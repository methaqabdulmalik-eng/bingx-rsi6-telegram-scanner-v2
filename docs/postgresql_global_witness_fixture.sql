-- F.7c.5.1 separate role and schema for same-host isolated tests only.
-- External deployment must provision separate physical provider/credentials.
CREATE ROLE f75_observer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
CREATE SCHEMA f75_witness;
CREATE TABLE f75_witness.pin (
    scope text PRIMARY KEY,
    body bytea NOT NULL CHECK(octet_length(body) BETWEEN 1 AND 4096),
    tag text NOT NULL CHECK(tag ~ '^[0-9a-f]{64}$')
);
REVOKE ALL ON SCHEMA f75_witness FROM PUBLIC;
REVOKE ALL ON f75_witness.pin FROM PUBLIC;
GRANT USAGE ON SCHEMA f75_witness TO f75_observer;
GRANT SELECT,INSERT ON f75_witness.pin TO f75_observer;
GRANT UPDATE(body,tag) ON f75_witness.pin TO f75_observer;

-- F.7c.5.4.3 authenticated independent database writer fence.
CREATE TABLE f75_witness.database_fence (
    scope text PRIMARY KEY REFERENCES f75_witness.pin(scope),
    body bytea NOT NULL CHECK(octet_length(body) BETWEEN 1 AND 4096),
    tag text NOT NULL CHECK(tag ~ '^[0-9a-f]{64}$')
);
REVOKE ALL ON f75_witness.database_fence FROM PUBLIC;
GRANT SELECT,INSERT ON f75_witness.database_fence TO f75_observer;
GRANT UPDATE(body,tag) ON f75_witness.database_fence TO f75_observer;

-- Automatic backup policy and immutable authenticated manifest.
CREATE TABLE f75_witness.backup_required (
    scope text PRIMARY KEY REFERENCES f75_witness.pin(scope),
    binding text NOT NULL CHECK(binding ~ '^[0-9a-f]{64}$')
);
CREATE TABLE f75_witness.backup_manifest (
    scope text NOT NULL REFERENCES f75_witness.backup_required(scope),
    revision bigint NOT NULL CHECK(revision>0),
    pin text NOT NULL CHECK(pin ~ '^[0-9a-f]{64}$'),
    digest text NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'),
    size bigint NOT NULL CHECK(size BETWEEN 1 AND 67108864),
    tag text NOT NULL CHECK(tag ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY(scope,revision)
);
REVOKE ALL ON f75_witness.backup_required,f75_witness.backup_manifest FROM PUBLIC;
GRANT SELECT,INSERT ON f75_witness.backup_required,f75_witness.backup_manifest TO f75_observer;
