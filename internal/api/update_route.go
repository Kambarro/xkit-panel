package api

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

// The current step is pinned separately from the release selected by the owner.
// A new download gets a unique ID even if two routes start at the same MAIN.
type updateRoute struct {
	ID      string   `json:"id"`
	Target  string   `json:"target"`
	Channel string   `json:"channel"`
	Steps   []string `json:"steps"`
	after   string
}

func (r *updateRoute) sameSelection(other *updateRoute) bool {
	if r == nil || other == nil {
		return r == other
	}
	return r.Target == other.Target && r.Channel == other.Channel && r.after == other.after && slices.Equal(r.Steps, other.Steps)
}

func (s *Server) verifyUpdateContinuation(target, after string) error {
	build := panelupdate.CurrentBuild()
	if build.Version != s.version || panelupdate.VerifyContinuation(restoreDBPath(), s.resultPath(), after, target, build) != nil {
		return errors.New("не подтверждены предыдущий этап и выбранная версия обновления")
	}
	if s.store == nil || panelupdate.CheckpointReady(s.store.DB(), s.version) != nil {
		return errors.New("не подтверждено завершение миграций обязательной версии MAIN")
	}
	return nil
}

func (s *Server) updateSelection(target, after string) (panelUpdateState, error) {
	steps, err := panelupdate.UpdateSteps(s.version, target)
	if err != nil {
		return panelUpdateState{}, err
	}
	if after != "" {
		if err := s.verifyUpdateContinuation(target, after); err != nil {
			return panelUpdateState{}, err
		}
	}
	next := panelUpdateState{Version: steps[0], Tag: steps[0], Channel: panelupdate.ChannelForTag(steps[0])}
	if len(steps) > 1 || after != "" {
		next.Route = &updateRoute{ID: rand.Text(), Target: target, Channel: panelupdate.ChannelForTag(target), Steps: steps, after: after}
	}
	return next, nil
}

func updateConflict(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	writeJSON(w, map[string]any{"ok": false, "error": message})
}

type installSelection struct {
	ID      string `json:"route_id"`
	Version string `json:"version"`
	Channel string `json:"channel"`
}

func readInstallSelection(w http.ResponseWriter, r *http.Request) (installSelection, error) {
	var selected installSelection
	if r.Body == nil || r.ContentLength == 0 && r.Body == http.NoBody {
		return selected, nil
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if err := d.Decode(&selected); err != nil {
		if err == io.EOF {
			return selected, nil
		}
		return selected, err
	}
	if d.Decode(new(any)) != io.EOF {
		return selected, errors.New("лишние данные запроса")
	}
	return selected, nil
}

// Rebuild the route at install time, including the previous job receipt.
// Never trust the client to choose a hop or to assert that a migration ran.
func (s *Server) confirmUpdateStep(state panelUpdateState, sel installSelection) error {
	mismatch := errors.New("выбранный этап обновления изменился; откройте обновление заново")
	target, after := state.Version, ""
	if state.Route != nil {
		if sel.ID != state.Route.ID || sel.Version != state.Version || sel.Channel != state.Channel {
			return mismatch
		}
		target, after = state.Route.Target, state.Route.after
	} else if sel.ID != "" || sel.Version != "" && sel.Version != state.Version || sel.Channel != "" && sel.Channel != state.Channel {
		return mismatch
	}
	step, err := s.updateSelection(target, after)
	if err != nil {
		return err
	}
	if step.Version != state.Version || step.Channel != state.Channel || !step.Route.sameSelection(state.Route) {
		return mismatch
	}
	return nil
}
