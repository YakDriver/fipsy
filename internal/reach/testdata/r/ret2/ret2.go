// Package ret2 returns function literals to r/lib, which is added to the
// graph first, so lib's edges to these functions come before their
// result nodes.
package ret2

func Leaf()       {}
func CalledLeaf() {}

// Returns is what r/lib stores.
func Returns() func() { return func() { Leaf() } }

// ReturnsCalled is what r/lib calls.
func ReturnsCalled() func() { return func() { CalledLeaf() } }
