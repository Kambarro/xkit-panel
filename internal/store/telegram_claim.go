package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
)

// MAIN 2.0.0 rejects new columns. Keep " <sha256>:<expires>" in the existing
// field. The initial space prevents the old bot matching a trimmed /start payload.
func claimDigest(token string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(token))) }

func (s *Store) IssueTelegramClaim(email, token string) error {
	return s.issueTelegramClaim(email, token, nil)
}

// IssueTelegramClaimFor checks the displayed subscription in the same write.
func (s *Store) IssueTelegramClaimFor(cl Client, token string) error {
	return s.issueTelegramClaim(cl.Email, token, &cl)
}

func (s *Store) issueTelegramClaim(email, token string, expected *Client) error {
	if _, err := hex.DecodeString(token); len(token) != 32 || err != nil {
		return fmt.Errorf("invalid invitation")
	}
	query := `UPDATE clients SET tg_claim_token=' '||?||':'||(unixepoch()+86400),updated_at=unixepoch()
 WHERE email=? AND tg_chat_id=0`
	args := []any{claimDigest(token), email}
	if expected != nil {
		query += ` AND uuid=? AND sub_id=? AND enabled=1 AND (expiry<=0 OR expiry>unixepoch())
 AND (quota_bytes<=0 OR used_bytes<quota_bytes)`
		args = append(args, expected.UUID, expected.SubID)
	}
	var id string
	return s.db.QueryRow(query+` RETURNING email`, args...).Scan(&id)
}

// Claim and invalidate in one SQLite statement, including the expiry check.
func (s *Store) RedeemTelegramClaim(chat int64, token string) (email, name string, err error) {
	if chat <= 0 || len(token) != 32 {
		return "", "", sql.ErrNoRows
	}
	err = s.db.QueryRow(`UPDATE clients SET tg_chat_id=?,tg_claim_token='',updated_at=unixepoch()
 WHERE tg_claim_token<>'' AND substr(tg_claim_token,1,66)=' '||?||':'
 AND CAST(substr(tg_claim_token,67) AS INTEGER)>unixepoch() AND enabled=1 AND tg_chat_id=0
 AND NOT EXISTS (SELECT 1 FROM clients WHERE tg_chat_id=?)
 RETURNING email,COALESCE(name,'')`, chat, claimDigest(token), chat).Scan(&email, &name)
	return
}
