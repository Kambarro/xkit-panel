package api

import (
	"context"

	"github.com/kambarro/xkit-panel/internal/store"
)

type coverConsent struct {
	OriginalPort int    `json:"original_port"`
	CoverID      string `json:"cover_id"`
}

// A fresh publication gets new ownership markers even on the same tag and port.
func (sites coverRegistry) publicationID(ib *store.Inbound) string {
	if !isHY2SiteInput(ib) {
		return ""
	}
	rec, ok := sites[ib.Tag]
	if !ok || rec.Port != ib.Port {
		return ""
	}
	return firstStamp([]any{ib.Tag, ib.Port, rec})
}

// Call with inboundMu and inboundRepair held through the inbound write.
func (s *Server) withdrawConfirmedCover(ctx context.Context, ib *store.Inbound, proof coverConsent) error {
	if !isHY2SiteInput(ib) {
		return nil
	}
	sites, err := s.readCovers()
	if err != nil || proof.OriginalPort != 0 && proof.OriginalPort != ib.Port {
		return errCoverChanged
	}
	if _, selected := sites[ib.Tag]; !selected {
		if proof.CoverID != "" {
			return errCoverChanged
		}
		return nil // No publication: keep legacy clients and initial setup working.
	}
	if proof.OriginalPort != ib.Port || proof.CoverID == "" || proof.CoverID != sites.publicationID(ib) {
		return errCoverChanged
	}
	return s.withdrawCover(ctx, ib)
}
