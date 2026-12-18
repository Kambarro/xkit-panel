//go:build xkit_probe

package nodesapi

import _ "embed"

// Both architectures are needed even for a single-architecture master.
//
//go:embed .probe-build/amd64.gz
var probeAMD []byte

//go:embed .probe-build/arm64.gz
var probeARM []byte

func init() {
	probeHelpers = map[string][]byte{"x86_64": probeAMD, "aarch64": probeARM}
}
