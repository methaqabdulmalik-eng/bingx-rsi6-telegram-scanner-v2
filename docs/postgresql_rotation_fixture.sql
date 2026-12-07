-- F.7c.3.2 fixture-only immutable rotation markers.
CREATE TABLE f73_fixture.rotation (
    scope text NOT NULL REFERENCES f73_fixture.head(scope),
    revision bigint NOT NULL CHECK (revision>1),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    previous_revision bigint NOT NULL CHECK (previous_revision=revision-1),
    previous_digest text NOT NULL CHECK (previous_digest ~ '^[0-9a-f]{64}$'),
    previous_anchor text NOT NULL CHECK (previous_anchor ~ '^[0-9a-f]{64}$'),
    blob bytea NOT NULL CHECK (octet_length(blob) BETWEEN 29 AND 67108864),
    signature text NOT NULL CHECK (signature ~ '^[0-9a-f]{128}$'),
    PRIMARY KEY(scope,revision)
);
REVOKE ALL ON f73_fixture.rotation FROM PUBLIC;
GRANT SELECT ON f73_fixture.rotation TO f63_adapter;
