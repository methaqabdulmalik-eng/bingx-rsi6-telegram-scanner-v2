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

-- Opt-in reviewed timing policy, synthetic scope only.
CREATE TABLE f73_fixture.lease_policy (
    scope text PRIMARY KEY REFERENCES f73_fixture.head(scope),
    ttl bigint NOT NULL CHECK(ttl BETWEEN 1000 AND 3600000),
    renew_before bigint NOT NULL CHECK(renew_before>=1000 AND renew_before<ttl),
    exposure_min bigint NOT NULL CHECK(exposure_min>=1000 AND exposure_min<=renew_before)
);
REVOKE ALL ON f73_fixture.lease_policy FROM PUBLIC;
GRANT SELECT ON f73_fixture.lease_policy TO f63_adapter;

-- Mandatory witness marker, installed before all segmented fixture tests.
CREATE TABLE f73_fixture.witness_required (
    scope text PRIMARY KEY REFERENCES f73_fixture.head(scope),
    binding text NOT NULL CHECK(binding ~ '^[0-9a-f]{64}$')
);
REVOKE ALL ON f73_fixture.witness_required FROM PUBLIC;
GRANT SELECT ON f73_fixture.witness_required TO f63_adapter;
