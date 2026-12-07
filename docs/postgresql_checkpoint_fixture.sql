-- F.6.4a isolated append-only snapshot evidence; execute only in test fixture.
CREATE TABLE f63_candidate.snapshot (
    scope text NOT NULL REFERENCES f63_candidate.head(scope),
    revision bigint NOT NULL CHECK(revision BETWEEN 0 AND 16384),
    ledger_digest text NOT NULL CHECK(ledger_digest ~ '^[0-9a-f]{64}$'),
    snapshot_digest text NOT NULL CHECK(snapshot_digest ~ '^[0-9a-f]{64}$'),
    blob bytea NOT NULL CHECK(octet_length(blob) BETWEEN 32 AND 33554464),
    PRIMARY KEY(scope,revision)
);
REVOKE ALL ON f63_candidate.snapshot FROM PUBLIC;
GRANT SELECT,INSERT ON f63_candidate.snapshot TO f63_adapter;
