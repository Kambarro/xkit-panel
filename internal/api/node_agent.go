package api

// node_agent.go — HTTP/инфраструктурный слой доступа к нодам по SSH и агенту.
// Логика (SSH-канал, токен агента, установка, метрики) — в internal/nodesapi
// (этап 1.4, шаг 2.7): пакет нод теперь владелец SSH, остальные домены получают
// его через Deps.SSH.
//
// GET  /api/nodes/agent?id= — метрики ноды изнутри
// POST /api/nodes/agent/install {id} — установить/переустановить агент

import (
	"context"
	"net/http"
)

const (
	agentPort    = 9101
	agentBinPath = "/usr/local/bin/xkit-agent"
)

func (s *Server) sshToNode(host, remote string) (string, error) {
	return s.nodesAPI().SSH(host, remote)
}

func (s *Server) sshToNodeContext(ctx context.Context, host, remote string) (string, error) {
	return s.nodesAPI().SSHContext(ctx, host, remote)
}

func (s *Server) agentToken(nodeID string) string { return s.nodesAPI().AgentToken(nodeID) }

func (s *Server) nodeAgentMetrics(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().AgentMetrics(w, r)
}

func (s *Server) nodeAgentInstall(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().AgentInstall(w, r)
}
