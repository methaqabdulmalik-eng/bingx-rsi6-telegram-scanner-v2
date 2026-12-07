-- Separate write-once role for isolated backup test; no remote provider.
CREATE ROLE f75_backup_writer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
CREATE SCHEMA f75_backup;
CREATE TABLE f75_backup.bundle (
    scope text NOT NULL,
    revision bigint NOT NULL CHECK(revision>0),
    pin text NOT NULL CHECK(pin ~ '^[0-9a-f]{64}$'),
    digest text NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'),
    blob bytea NOT NULL CHECK(octet_length(blob) BETWEEN 1 AND 67108864),
    PRIMARY KEY(scope,revision)
);
REVOKE ALL ON SCHEMA f75_backup FROM PUBLIC;
REVOKE ALL ON f75_backup.bundle FROM PUBLIC;
GRANT USAGE ON SCHEMA f75_backup TO f75_backup_writer;
GRANT SELECT,INSERT ON f75_backup.bundle TO f75_backup_writer;
