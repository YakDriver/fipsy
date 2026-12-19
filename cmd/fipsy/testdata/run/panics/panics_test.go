package panics

import "testing"

func TestPanics(t *testing.T) {
	Panics()
}

// TestAfter doesn't run: the panic before it ends the test binary.
func TestAfter(t *testing.T) {}
