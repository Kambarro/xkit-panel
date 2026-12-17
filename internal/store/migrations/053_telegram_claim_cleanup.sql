-- Legacy links have no expiry. Never reset a client's existing Telegram binding.
UPDATE clients SET tg_claim_token='', tg_claim_until=0
WHERE tg_claim_token<>'' AND (tg_claim_until<=unixepoch() OR length(tg_claim_token)<>64);
CREATE UNIQUE INDEX IF NOT EXISTS idx_client_claim_digest ON clients(tg_claim_token) WHERE tg_claim_token<>'';