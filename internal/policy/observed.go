package policy

import (
	"slices"
	"strings"
)

// EvidenceObserved is the evidence kind for a use that a run under
// GODEBUG=fips140=only rejected at the use's own line (docs/design/initial.md,
// Evidence). A run underapproximates: it shows only what its tests execute.
const EvidenceObserved = "observed"

// Results of a use in a run under GODEBUG=fips140=only.
const (
	// ObservedFailed is a use that a panic's call site is.
	ObservedFailed = "failed"
	// ObservedReached is a use in a block the run's coverage counted, which
	// no failure matched. An error has no stack, so it matches no use.
	ObservedReached = "reached"
	// ObservedNotReached is a use in a block the run's coverage didn't count.
	ObservedNotReached = "not-reached"
	// ObservedUnknown is a use the run has no coverage for.
	ObservedUnknown = "unknown"
)

// ObservedResults lists the results of a use in a run.
var ObservedResults = []string{ObservedFailed, ObservedReached, ObservedNotReached, ObservedUnknown}

// Observed is what a run under GODEBUG=fips140=only showed of a use.
type Observed struct {
	Result string `json:"result"`
	// Tests are the tests that failed at the use, as package.Test.
	Tests []string `json:"tests,omitempty"`
	// Message is the failure's message.
	Message string `json:"message,omitempty"`
}

// OnlyMarker is in every error and panic message from fips140=only. A
// failure without it or UnavailableMarker is about something else, such as
// a bad input, and doesn't show enforcement.
const OnlyMarker = "FIPS 140-only mode"

// UnavailableMarker is in the errors from an algorithm the module doesn't
// have, such as ML-DSA in v1.0.0. They fail in every mode.
const UnavailableMarker = "unavailable in FIPS 140-3 Go Cryptographic Module"

// Run checks, which compare a run under GODEBUG=fips140=only with the
// classes.
const (
	RuleObservedApproved    = "observed-approved"
	RuleObservedUnexplained = "observed-unexplained"
)

const godebugDoc = goDoc + "#the-fips140-godebug-option"

// RunRules are fipsy run's checks. Each fails a run.
var RunRules = []BuildRule{
	{
		ID: RuleObservedApproved, Level: LevelFail,
		Check:  "A panic under GODEBUG=fips140=only has its call site at an approved use, so the run rejected what fipsy approves.",
		Source: godebugDoc,
	},
	{
		ID: RuleObservedUnexplained, Level: LevelFail,
		Check:  "A failure under GODEBUG=fips140=only, outside test code, that no use explains: no use of the failing package, or of an algorithm it names, is anything but approved.",
		Source: godebugDoc,
	},
}

// onlyRejection is a failure under fips140=only of a use the Security
// Policy allows. rules' Only fields explain it, and packages are the
// packages whose uses can cause it.
type onlyRejection struct {
	rules    []string
	modules  []string
	packages []string
	message  string
}

const gcmRejection = "crypto/cipher: use of GCM with arbitrary IVs is not allowed in " + OnlyMarker

// onlyRejections are the rejections that the differential test lists as
// differences.
var onlyRejections = []onlyRejection{
	{rules: []string{"gcm-nonce"}, modules: allModules, packages: []string{"crypto/cipher"}, message: gcmRejection},
	{rules: []string{"hpke-gcm-nonce"}, modules: v10, packages: []string{"crypto/hpke"}, message: gcmRejection},
	{
		rules: []string{"pbkdf2-key"}, modules: v10, packages: []string{"crypto/pbkdf2"},
		message: "crypto/pbkdf2: use of keys shorter than 112 bits is not allowed in " + OnlyMarker,
	},
}

// ExpectedRejection returns the rules whose Only field explains msg, a
// failure under fips140=only with module version v, and the packages whose
// uses can cause it, or nil when no rule does. The same message can come
// from a use the Security Policy forbids, so a caller has to find a use of
// one of the packages. An empty v, when the target's module isn't known,
// gets every rejection.
func ExpectedRejection(v, msg string) (rules, packages []string) {
	for _, r := range onlyRejections {
		if (v == "" || slices.Contains(r.modules, v)) && strings.Contains(msg, r.message) {
			rules, packages = append(rules, r.rules...), append(packages, r.packages...)
		}
	}
	return rules, packages
}
