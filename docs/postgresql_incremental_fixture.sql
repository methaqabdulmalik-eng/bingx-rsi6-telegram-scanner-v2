-- F7-FINAL synthetic immutable deduplicated checkpoint chunks.
CREATE TABLE f63_candidate.snapshot_chunk (
    scope text NOT NULL REFERENCES f63_candidate.head(scope),
    chunk_id text NOT NULL CHECK(chunk_id ~ '^[0-9a-f]{64}$'),
    blob bytea NOT NULL CHECK(octet_length(blob) BETWEEN 29 AND 4124),
    PRIMARY KEY(scope,chunk_id)
);
REVOKE ALL ON f63_candidate.snapshot_chunk FROM PUBLIC;
GRANT SELECT,INSERT ON f63_candidate.snapshot_chunk TO f63_adapter;
