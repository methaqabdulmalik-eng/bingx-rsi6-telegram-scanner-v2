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
