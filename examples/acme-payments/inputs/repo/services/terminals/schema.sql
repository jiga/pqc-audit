-- Terminal registry: one row per payment terminal. Fictional example schema, not meant to run.
-- Enrolment stores each terminal's ECDSA P-256 attestation key (attestation.py) as base64 DER: 91 bytes, 124 characters.
CREATE TABLE terminals (
    terminal_id                 varchar(32)  PRIMARY KEY,
    merchant_id                 varchar(32)  NOT NULL,
    attestation_public_key      varchar(128) NOT NULL,
    attestation_key_fingerprint char(64)     NOT NULL,
    enrolled_at                 timestamptz  NOT NULL
);
