package api

// node_quality.go — HTTP-слой истории качества нод. Логика — в internal/nodesapi.
//
// GET  /api/nodes/quality?id=&period= — история одной ноды
// GET  /api/nodes/quality/all — сравнение всех нод
// POST /api/nodes/quality/reset {id} — сброс статистики

import (
	"context"
	"fmt"
	"net/http"
	"os"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
)

// nodesAPI собирает домен нод: действия, требующие контроллера/мастер-конфига,
// приходят из api (домен нод не знает про *Server).
func (s *Server) nodesAPI() *nodesapi.API {
	return nodesapi.NewDeps(nodesapi.Deps{
		Store:      s.store,
		ReadOnline: s.onlineSample,
		Ctrl:       func() *balancer.Controller { return s.ctrl },
		PushAssignment: func(ctx context.Context, email, country string) error {
			if s.ctrl == nil {
				return fmt.Errorf("controller недоступен")
			}
			_, err := s.ctrl.PushAssignment(ctx, email, country)
			return err
		},
		Exec:            s.execLogged,
		GetNode:         s.getNode,
		RemoveMasterOut: s.removeMasterOutbound,
		RestartXray:     s.restartXrayAndSync,
		XrayPinned:      xrayPinnedVersion,
		ValidVersion:    validVersion,
		Releases:        releasesForNodes,
		MasterSnapshot: func() ([]byte, error) {
			balancer.LockMasterConfig()
			defer balancer.UnlockMasterConfig()
			return os.ReadFile(masterConfigPath)
		},
		WriteMasterConfig: func(data []byte) error {
			balancer.LockMasterConfig()
			defer balancer.UnlockMasterConfig()
			return writeMasterConfigAtomic(data)
		},
		VerifyMTU:   verifyConfigMTU,
		IPv4OnlyDNS: ipv4OnlyDNS,
		FreedomIPv4: freedomIPv4,
		AWGState: func(nodeID string) (bool, int) {
			cascadesMu.Lock()
			defer cascadesMu.Unlock()
			if c := cascades[nodeID]; c != nil {
				return c.running, c.nodePort
			}
			return false, 0
		},
		StartAWG: func(nodeID, host string, awgPort int) error {
			_, err := s.startAWGCascade(nodeID, host, awgPort)
			return err
		},
		StopAWGPersist: s.stopAWGCascadePersist,
		StartApplyJob:  s.startApplyJob,
		SetJobTransport: func(nodeID, tr string) {
			applyJobsMu.Lock()
			if j := applyJobs[nodeID]; j != nil {
				j.mu.Lock()
				j.transport = tr
				j.mu.Unlock()
			}
			applyJobsMu.Unlock()
		},
		AWGSocksPort: func(nodeID string) (int, bool) {
			cascadesMu.Lock()
			c := cascades[nodeID]
			cascadesMu.Unlock()
			if c == nil || !c.running {
				return 0, false
			}
			c.mu.Lock()
			port := c.socksPort
			c.mu.Unlock()
			return port, true
		},
		StopAWGAndRestore: s.stopAWGCascadeAndRestore,
		XrayAvailable:     func() bool { return s.xray != nil },
		XrayAddInbound: func(ctx context.Context, inboundJSON string) error {
			if s.xray == nil {
				return errNoXray
			}
			return s.xray.AddInbound(ctx, inboundJSON)
		},
		XrayRemoveInbound: func(ctx context.Context, tag string) error {
			if s.xray == nil {
				return errNoXray
			}
			return s.xray.RemoveInbound(ctx, tag)
		},
		XrayLockRules: func() {
			if s.xray != nil {
				s.xray.LockRules()
			}
		},
		XrayUnlockRules: func() {
			if s.xray != nil {
				s.xray.UnlockRules()
			}
		},
		XrayRemoveUserRule: func(ctx context.Context, tag string) {
			if s.xray != nil {
				_ = s.xray.RemoveUserRule(ctx, tag)
			}
		},
		ProvisionStep:         provisionSetStep,
		ProvisionError:        provisionSetError,
		ProvisionDone:         provisionSetDone,
		TotalSteps:            provisionTotalSteps,
		NewUUID:               newUUID,
		InsertSurveyRule:      s.insertSurveyRule,
		UnregisterSurveyRule:  balancer.UnregisterSurveyRule,
		DeliverNodeConfig:     s.deliverNodeConfig,
		RewriteMasterOutbound: s.rewriteMasterOutbound,
		UserProto:             userProto,
		ParamsFromCfg:         s.paramsFromCfg,
		ApplyBothEnds:         s.applyTunnelBothEnds,
		SurveyRunning:         surveyRunning,
		GenKeys:               genRealityKeys,
		ValidTunnelField:      validTunnelField,
		SyncFirewall:          s.syncFirewall,
		MasterPublicIP:        s.publicIP,
	})
}

func (s *Server) nodeQuality(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().Quality(w, r)
}

func (s *Server) nodesQualityAll(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().QualityAll(w, r)
}

func (s *Server) nodeQualityReset(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().QualityReset(w, r)
}
