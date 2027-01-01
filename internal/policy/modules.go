// Package policy holds the FIPS 140-3 policy fipsy checks against: the
// versions of the Go Cryptographic Module and their validations, and the rules
// for build settings.
package policy

import (
	"slices"
	"strings"
)

// LastChecked is when the module data was last compared with its sources: the
// CMVP certificate pages and the Security Policies they link.
const LastChecked = "2026-12-10"

const (
	goDoc      = "https://go.dev/doc/security/fips140"
	goDebugDoc = "https://go.dev/doc/godebug#go-126"
	tlsEMS     = "https://github.com/golang/go/blob/go1.27.5/src/crypto/tls/handshake_client.go"
	sp5247     = "https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5247.pdf"
	sp5581     = "https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf"
)

// Module is one version of the Go Cryptographic Module and its validation.
type Module struct {
	// Version is the module version, such as "v1.26.0".
	Version string `json:"version"`
	// Snapshot is the GOFIPS140 value the Security Policy requires in build
	// info, such as "v1.26.0-cd900eea". It identifies the validated source.
	Snapshot string `json:"snapshot"`
	// AvailableIn says where the validated snapshot ships.
	AvailableIn string   `json:"available_in"`
	CMVP        string   `json:"cmvp"`
	CAVP        []string `json:"cavp"`
	Status      string   `json:"status"`
	// Sunset is the certificate's sunset date, as YYYY-MM-DD.
	Sunset string `json:"sunset"`
	Caveat string `json:"caveat"`
	// Platforms are the GOOS/GOARCH pairs with a tested module binary in the
	// Security Policy's Table 2.
	Platforms []string `json:"platforms"`
	// Source is the Security Policy.
	Source string `json:"source"`
}

// platforms common to every module version so far (Table 2 of Security
// Policies 5247 and 5581).
var platforms = []string{
	"darwin/arm64",
	"freebsd/amd64",
	"linux/amd64",
	"linux/arm",
	"linux/arm64",
	"linux/mips64",
	"linux/ppc64le",
	"linux/s390x",
	"windows/amd64",
	"windows/arm64",
}

// modules lists module versions, newest first.
var modules = []Module{
	{
		Version:     "v1.26.0",
		Snapshot:    "v1.26.0-cd900eea",
		AvailableIn: "Go 1.26.12, 1.27.5, and 1.28",
		CMVP:        "5581",
		CAVP:        []string{"A8028"},
		Status:      "Active",
		Sunset:      "2031-11-12",
		Caveat:      "When operated in approved mode. No assurance of minimum security of SSPs (e.g., keys, bit strings) that are externally loaded, or of SSPs established with externally loaded SSPs.",
		Platforms:   platforms,
		Source:      sp5581,
	},
	{
		Version:     "v1.0.1",
		Snapshot:    "v1.0.1",
		AvailableIn: "https://geomys.org/fips140-wasm",
		CMVP:        "5247",
		CAVP:        []string{"A6650", "A8668"},
		Status:      "Active",
		Sunset:      "2031-04-26",
		Caveat:      "When operated in approved mode. No assurance of the minimum strength of generated SSPs (e.g., keys). No assurance of minimum security of SSPs (e.g., keys, bit strings) that are externally loaded, or of SSPs established with externally loaded SSPs.",
		// v1.0.1 adds js/wasm (Security Policy 5247, Table 2).
		Platforms: append([]string{"js/wasm"}, platforms...),
		Source:    sp5247,
	},
	{
		Version:     "v1.0.0",
		Snapshot:    "v1.0.0-c2097c7c",
		AvailableIn: "Go 1.24.8, 1.25.2, and 1.26",
		CMVP:        "5247",
		CAVP:        []string{"A6650", "A8668"},
		Status:      "Active",
		Sunset:      "2031-04-26",
		Caveat:      "When operated in approved mode. No assurance of the minimum strength of generated SSPs (e.g., keys). No assurance of minimum security of SSPs (e.g., keys, bit strings) that are externally loaded, or of SSPs established with externally loaded SSPs.",
		Platforms:   platforms,
		Source:      sp5247,
	},
}

// moduleFor finds the module whose version a GOFIPS140 value names. A value
// names a version when it equals the version or starts with the version and a
// dash. It doesn't need to be the validated snapshot.
func moduleFor(gofips140 string) (Module, bool) {
	for _, m := range modules {
		if gofips140 == m.Version || strings.HasPrefix(gofips140, m.Version+"-") {
			return m, true
		}
	}
	return Module{}, false
}

// newestActive returns the newest module with an Active certificate.
func newestActive() (Module, bool) {
	for _, m := range modules {
		if m.Status == "Active" {
			return m, true
		}
	}
	return Module{}, false
}

// ModuleByVersion returns the module with version v, such as "v1.26.0".
func ModuleByVersion(v string) (Module, bool) {
	i := slices.IndexFunc(modules, func(m Module) bool { return m.Version == v })
	if i < 0 {
		return Module{}, false
	}
	return modules[i], true
}

// ModuleVersions lists the module versions fipsy knows, newest first.
func ModuleVersions() []string {
	return slices.Clone(allModules)
}

// KnownModule reports whether v is a module version fipsy knows, such as
// "v1.26.0".
func KnownModule(v string) bool {
	return slices.Contains(allModules, v)
}
