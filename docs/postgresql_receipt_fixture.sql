-- Synthetic strict immutable payload/identity binding. No live deployment.
CREATE TABLE f63_candidate.operation_binding (
    scope text NOT NULL REFERENCES f63_candidate.head(scope),
    op text NOT NULL CHECK(op ~ '^[0-9a-f]{64}$'),
    blob bytea NOT NULL CHECK(octet_length(blob) BETWEEN 28 AND 65564),
    PRIMARY KEY(scope,op)
);
REVOKE ALL ON f63_candidate.operation_binding FROM PUBLIC;
GRANT SELECT,INSERT ON f63_candidate.operation_binding TO f63_adapter;
