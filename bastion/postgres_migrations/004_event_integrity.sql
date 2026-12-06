-- Preserve historical broker payloads and deduplication identities.
ALTER TABLE bastion.events ADD COLUMN envelope_digest text NOT NULL DEFAULT '';
UPDATE bastion.events SET envelope_digest=encode(sha256(convert_to(body,'UTF8')),'hex');
