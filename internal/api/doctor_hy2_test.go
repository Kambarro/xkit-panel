package api

import (
	"strings"
	"testing"
)

func TestDoctorHy2PreservesLiveOnFailure(t *testing.T) {
	s, email, tag := r01LiveHy2(t)
	ib, _ := s.store.GetInbound(tag)
	bad := *ib
	bad.Stream = `{"security":"broken"}`
	if err := s.store.UpsertInbound(bad); err != nil {
		t.Fatal(err)
	}
	if s.fixHysteria2(tag) == nil {
		t.Error("invalid stream applied")
	}
	if !inboundUserExists(t, s, tag, email) {
		t.Fatal("working user lost")
	}
	if got, _ := s.store.GetInbound(tag); *got != bad {
		t.Fatal("overwrote DB")
	}
	ib.Settings = strings.ReplaceAll(ib.Settings, `"version":2`, `"version":1`)
	if err := s.store.UpsertInbound(*ib); err != nil {
		t.Fatal(err)
	}
	if err := s.fixHysteria2(tag); err != nil {
		t.Fatal(err)
	}
	if c := s.doctorHy2Smoke(); len(c) != 1 || c[0].Status != "ok" {
		t.Fatal(c)
	}
}
func TestDoctorHy2RefusesDisabled(t *testing.T) {
	s, _, tag := r01LiveHy2(t)
	s.store.SetInboundEnabled(tag, false)
	if s.fixHysteria2(tag) == nil {
		t.Fatal("disabled")
	}
}
func TestDoctorHy2RollbackAfterSaveFailure(t *testing.T) {
	s, email, tag := r01LiveHy2(t)
	ib, _ := s.store.GetInbound(tag)
	if _, err := s.store.DB().Exec(`UPDATE clients SET uuid='33333333-3333-4444-8555-666666666666'; CREATE TRIGGER reject_hy BEFORE UPDATE ON inbounds BEGIN SELECT RAISE(FAIL,'no write'); END`); err != nil {
		t.Fatal(err)
	}
	if s.fixHysteria2(tag) == nil {
		t.Fatal("claimed success")
	}
	if got, _ := s.store.GetInbound(tag); *got != *ib || !s.xray.HasInboundAccounts(t.Context(), tag, ib.Protocol, "", map[string]string{email: "22222222-3333-4444-8555-666666666666"}) {
		t.Fatal("rollback failed")
	}
}
func TestDoctorHy2DetectsStaleAccess(t *testing.T) {
	s, _, tag := r01LiveHy2(t)
	if _, err := s.store.DB().Exec(`UPDATE clients SET uuid='33333333-3333-4444-8555-666666666666'`); err != nil {
		t.Fatal(err)
	}
	if c := s.doctorHy2Smoke(); len(c) != 1 || !c[0].Fixable || c[0].Status != "error" {
		t.Fatal("stale saved credential accepted")
	}
	if err := s.fixHysteria2(tag); err != nil {
		t.Fatal(err)
	}
	if c := s.doctorHy2Smoke(); len(c) != 1 || c[0].Status != "ok" {
		t.Fatal("repair failed")
	}
}
