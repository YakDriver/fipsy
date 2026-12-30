package lib

import "testing"

func TestCalled(t *testing.T) { fromTest() }

func fromTest() {}

// Testhelper isn't a test: a lowercase letter follows Test.
func Testhelper() { fromHelper() }

func fromHelper() {}

// ExampleCalled has no output, so go test compiles it but doesn't run it.
func ExampleCalled() { fromSilentExample() }

func fromSilentExample() {}

func ExampleUncalled() {
	fromExample()
	// Output:
}

func fromExample() {}

var otherElems = map[string]func(){}

// TestShare makes testShared share otherElems's storage in the test binary.
func TestShare(t *testing.T) { testShared = otherElems }
