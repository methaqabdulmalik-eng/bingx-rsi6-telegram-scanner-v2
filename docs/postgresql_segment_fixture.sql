-- F.7c.3.1 isolated synthetic schema; never installed in production.
CREATE SCHEMA f73_fixture;
CREATE TABLE f73_fixture.head (
    scope text PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision>0),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    anchor text NOT NULL CHECK (anchor ~ '^[0-9a-f]{64}$')
);
CREATE TABLE f73_fixture.event (
    scope text NOT NULL REFERENCES f73_fixture.head(scope),
    revision bigint NOT NULL CHECK (revision>0),
    previous text NOT NULL CHECK (previous ~ '^[0-9a-f]{64}$'),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    blob bytea NOT NULL CHECK (octet_length(blob) BETWEEN 28 AND 65564),
    PRIMARY KEY(scope,revision)
);
REVOKE ALL ON SCHEMA f73_fixture FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA f73_fixture FROM PUBLIC;
GRANT USAGE ON SCHEMA f73_fixture TO f63_adapter;
GRANT SELECT ON f73_fixture.head,f73_fixture.event TO f63_adapter;
GRANT INSERT ON f73_fixture.event TO f63_adapter;
GRANT UPDATE(revision,digest) ON f73_fixture.head TO f63_adapter;

-- Opt-in fixture completion guard; adapter cannot remove or alter it.
CREATE TABLE f73_fixture.completion_guard (
    scope text PRIMARY KEY REFERENCES f73_fixture.head(scope)
);
REVOKE ALL ON f73_fixture.completion_guard FROM PUBLIC;
GRANT SELECT ON f73_fixture.completion_guard TO f63_adapter;
