package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
)

// Store only the digest: a database export must not double as an invitation.
func claimDigest(token string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(token))) }

func (s *Store) IssueTelegramClaim(email, token string) error {
	if _, err := hex.DecodeString(token); len(token) != 32 || err != nil {
		return fmt.Errorf("invalid invitation")
	}
	var id string
	return s.db.QueryRow(`UPDATE clients SET tg_claim_token=?,tg_claim_until=unixepoch()+86400,updated_at=unixepoch()
 WHERE email=? AND tg_chat_id=0 RETURNING email`, claimDigest(token), email).Scan(&id)
}

// Claim and invalidate in one SQLite statement, including the expiry check.
func (s *Store) RedeemTelegramClaim(chat int64, token string) (email, name string, err error) {
	if chat <= 0 || len(token) != 32 {
		return "", "", sql.ErrNoRows
	}
	err = s.db.QueryRow(`UPDATE clients SET tg_chat_id=?,tg_claim_token='',tg_claim_until=0,updated_at=unixepoch()
 WHERE tg_claim_token=? AND tg_claim_until>unixepoch() AND enabled=1 AND tg_chat_id=0
 RETURNING email,COALESCE(name,'')`, chat, claimDigest(token)).Scan(&email, &name)
	return
}
