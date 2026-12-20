-- Replayed on open. Invalidate legacy plaintext invitations without touching bindings.
UPDATE clients SET tg_claim_token=''
WHERE tg_claim_token<>'' AND (substr(tg_claim_token,1,1)<>' '
  OR substr(tg_claim_token,66,1)<>':' OR substr(tg_claim_token,67) GLOB '*[^0-9]*'
  OR CAST(substr(tg_claim_token,67) AS INTEGER)<=unixepoch());