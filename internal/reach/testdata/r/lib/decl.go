package lib

// called has an initializer with a call, and uninitialized none, so
// neither has a summary of its own. Each still has a declaration.
var called = funcs()

var uninitialized func()

// Declared reads both.
func Declared() {
	_ = called
	_ = uninitialized
}

func funcs() []func() { return nil }
