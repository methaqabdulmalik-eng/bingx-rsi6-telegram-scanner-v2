-- F.7c.2.4 disposable PostgreSQL fixture only. No production migration.
CREATE TABLE f63_candidate.reclaimed_prefix (
    scope text PRIMARY KEY REFERENCES f63_candidate.head(scope),
    revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 16384),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    blob bytea NOT NULL CHECK (octet_length(blob) BETWEEN 29 AND 67108864),
    signature text NOT NULL CHECK (signature ~ '^[0-9a-f]{128}$')
);
REVOKE ALL ON f63_candidate.reclaimed_prefix FROM PUBLIC;
GRANT SELECT ON f63_candidate.reclaimed_prefix TO f63_adapter;
