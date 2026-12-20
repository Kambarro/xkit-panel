package panelupdate

import (
	"cmp"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// Release policy travels in the signed executable. Never infer a mandatory
// migration from the order, completeness or descriptions of GitHub releases.
var checkpoints = [...]string{"2.1.0"}

type releaseNumber struct {
	parts    [3]uint64
	dev      bool
	revision uint64
}

func parseRelease(tag string) (releaseNumber, error) {
	var v releaseNumber
	invalid := errors.New("некорректная версия панели")
	if len(tag) > 96 || ChannelForTag(tag) == "" {
		return v, invalid
	}
	base, rev, dev := strings.Cut(tag, "-dev.")
	v.dev = dev
	fields := strings.Split(base, ".")
	if dev {
		fields = append(fields, rev)
	}
	for i, s := range fields {
		n, e := strconv.ParseUint(s, 10, 64)
		if e != nil || strconv.FormatUint(n, 10) != s {
			return v, invalid
		}
		if i < 3 {
			v.parts[i] = n
		} else {
			v.revision = n
		}
	}
	return v, nil
}
func (v releaseNumber) compare(w releaseNumber) int {
	if c := slices.Compare(v.parts[:], w.parts[:]); c != 0 {
		return c
	}
	if v.dev != w.dev {
		if v.dev {
			return -1
		}
		return 1
	}
	return cmp.Compare(v.revision, w.revision)
}

func IsCheckpoint(version string) bool { return slices.Contains(checkpoints[:], version) }

// RequiredCheckpoint is strict: a prerelease of a checkpoint is not that MAIN.
func RequiredCheckpoint(version string) (string, error) {
	steps, e := planSteps("0.0.0", version, checkpoints[:])
	if e != nil || len(steps) < 2 {
		return "", e
	}
	return steps[len(steps)-2], nil
}

// UpdateSteps includes the exact selected target. A rollback is not an upgrade:
// leave its DB compatibility test and independent Recovery intact.
func UpdateSteps(current, target string) ([]string, error) {
	return planSteps(current, target, checkpoints[:])
}

func planSteps(current, target string, mandatory []string) ([]string, error) {
	from, e := parseRelease(current)
	if e != nil {
		return nil, e
	}
	to, e := parseRelease(target)
	if e != nil {
		return nil, e
	}
	var last releaseNumber
	var steps []string
	for _, tag := range mandatory {
		gate, e := parseRelease(tag)
		if e != nil || gate.dev || gate.compare(last) <= 0 {
			return nil, errors.New("некорректный порядок обязательных версий MAIN")
		}
		last = gate
		if gate.compare(from) > 0 && gate.compare(to) < 0 {
			steps = append(steps, tag)
		}
	}
	return append(steps, target), nil
}
