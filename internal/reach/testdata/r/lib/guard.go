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

// ShadowPanic's panic is a variable, which returns.
func ShadowPanic() {
	panic := func(any) {}
	if fips140.Enabled() {
		panic("x")
	}
	inAfterShadow()
}

func inAfterShadow() {}

// Goto can jump past the guard's return to legacy.
func Goto(flag bool) {
	if flag {
		goto legacy
	}
	if fips140.Enabled() {
		return
	}
	inBeforeLabel()
legacy:
	inAfterLabel()
}

func inBeforeLabel() {}

func inAfterLabel() {}

// Short has guards that && and || skip.
func Short() {
	if !fips140.Enabled() && legacyCheck() {
		inShort()
	}
	if fips140.Enabled() || legacyCheck2() {
		inShortTaken()
	}
	if cond() {
		inIfTaken()
	} else if !fips140.Enabled() {
		inElseIf()
	}
}

func legacyCheck() bool { return true }

func legacyCheck2() bool { return true }

func inShort() {}

func inShortTaken() {}

func inIfTaken() {}

func inElseIf() {}

// RunLit is a package-level literal with a guard variable.
var RunLit = func() {
	on := fips140.Enabled()
	if !on {
		inLitGuard()
	}
}

func inLitGuard() {}

var hashFn = func() {}

// StoreGuarded stores into hashFn only outside FIPS 140-3 mode.
func StoreGuarded() {
	if !fips140.Enabled() {
		hashFn = inStoredGuarded
	}
	hashFn()
}

func inStoredGuarded() {}
