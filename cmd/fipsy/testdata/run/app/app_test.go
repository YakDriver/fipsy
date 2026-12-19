package app

import "testing"

func TestSum(t *testing.T) {
	Sum()
}

func TestErrors(t *testing.T) {
	if err := Errors(); err != nil {
		t.Fatal(err)
	}
}

func TestSwallowed(t *testing.T) {
	Swallowed()
}
