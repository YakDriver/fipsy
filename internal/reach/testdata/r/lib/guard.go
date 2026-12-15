package lib

import "crypto/fips140"

var modes = map[string]func(){}

// init registers legacyMode only outside FIPS 140-3 mode, as
// golang.org/x/crypto/ssh does.
func init() {
	modes["a"] = approvedMode
	if fips140.Enabled() {
		return
	}
	modes["b"] = legacyMode
}

func approvedMode() {}

func legacyMode() {}

// Modes runs every registered mode.
func Modes() {
	for _, f := range modes {
		f()
	}
}

// Guarded has each kind of guard.
func Guarded() {
	if !fips140.Enabled() {
		inNotFIPS()
	} else {
		inFIPS()
	}
	on := fips140.Enabled()
	if on && cond() {
		inOnAnd()
	}
	if !on {
		inNotOn()
	}
	reset := fips140.Enabled()
	reset = cond()
	if !reset {
		inReset()
	}
}

func cond() bool { return true }

func inNotFIPS() {}

func inFIPS() {}

func inOnAnd() {}

func inNotOn() {}

// inReset is reachable: reset is assigned again, so it isn't a guard.
func inReset() {}
