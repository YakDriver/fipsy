package lib

import _ "unsafe" // for go:linkname

// Stores into the elements of unexported variables whose storage only they
// hold are the variables': only code that reads the variable gets them.
var (
	unreadElems = map[string]func(){}
	readElems   = map[string]func(){}
	checked     = map[string]func(){}
	slots       = make([]func(), 1)
	array       [1]func()
)

func init() {
	unreadElems["a"] = inUnreadElems
	readElems["a"] = inReadElems
	checked["a"] = inChecked
	slots[0] = inSlots
	array[0] = inArray
}

func inUnreadElems() {}

func inReadElems() {}

func inChecked() {}

func inSlots() {}

func inArray() {}

// ReadElems reads readElems.
func ReadElems() { readElems["a"]() }

// Check only tests whether checked holds elements, which gets none.
func Check() bool {
	_, ok := checked["a"]
	return ok && checked["b"] != nil && nil != checked["c"]
}

// Each of these variables can share its storage, so a store into one of
// its elements counts where it's made.
var (
	Exported   = map[string]func(){}
	reassigned = map[string]func(){}
	addressed  = map[string]func(){}
	methods    = methodMap{}
	testShared = map[string]func(){}
	// A call's result can be another variable's storage.
	returned = newMap()
	//go:linkname linked
	linked = map[string]func(){}
	// A store with a call counts where it's made, as the call can use
	// what it stores.
	withCall = map[string]func(){}
)

func init() {
	Exported["a"] = inExported
	reassigned["a"] = inReassigned
	addressed["a"] = inAddressed
	methods["a"] = inMethods
	testShared["a"] = inTestShared
	returned["a"] = inReturned
	linked["a"] = inLinked
	withCall["a"] = wrap(inWithCall)
}

func inExported() {}

func inReassigned() {}

func inAddressed() {}

func inMethods() {}

func inTestShared() {}

func inReturned() {}

func inLinked() {}

func inWithCall() {}

// Reassign replaces reassigned with storage the caller can hold.
func Reassign(m map[string]func()) { reassigned = m }

// Address gives code a pointer through which it can replace addressed.
func Address() *map[string]func() { return &addressed }

type methodMap map[string]func()

func (m *methodMap) clear() { *m = methodMap{} }

// clearMethods names methods in a selector, as a pointer method does.
func clearMethods() { methods.clear() }

func newMap() map[string]func() { return map[string]func(){} }

func wrap(f func()) func() { return f }

// AsmElems is implemented in asm.s, which names asmElems, so what a store
// puts there is reachable from the package's assembly, as Asm is.
func AsmElems()

var asmElems = map[string]func(){}

func init() { asmElems["a"] = inAsmElems }

func inAsmElems() {}

// r/pull names pulledElems in a linkname.
var pulledElems = map[string]func(){}

func init() { pulledElems["a"] = inPulledElems }

func inPulledElems() {}

// A call in a stored value runs where the store is made, with what it's
// given, but the rest of the value is the variable's.
type holder struct {
	f func()
	n int
}

func (h *holder) self() *holder { return h }

func count() int { fromCount(); return 0 }

func fromCount() {}

var (
	splitVar     = &holder{f: inSplitVar, n: count()}
	splitElems   = map[string]*holder{}
	splitStored  *holder
	chained      = (&holder{f: inChained}).self()
	litWithCalls = &holder{f: func() { inLitWithCalls() }, n: count()}
)

func init() {
	splitElems["a"] = &holder{f: inSplitElems, n: count()}
	splitStored = &holder{f: inSplitStored, n: count()}
}

func inSplitVar() {}

func inSplitElems() {}

func inSplitStored() {}

func inChained() {}

func inLitWithCalls() {}

// Code that makes a variable share storage without assigning it a value
// refers to it, so what's stored in it is reachable once that code is.
var (
	ranged   = map[string]func(){}
	rangeSrc = []map[string]func(){{}}
	multiA   = map[string]func(){}
	multiB   = map[string]func(){}
	// Neither initializer refers to the other.
	initA, initB = two()
)

func two() (map[string]func(), map[string]func()) {
	m := map[string]func(){}
	return m, m
}

func init() {
	ranged["a"] = inRanged
	multiB["a"] = inMulti
	initB["a"] = inInitMulti
}

func inRanged() {}

func inMulti() {}

func inInitMulti() {}

// Alias makes ranged share rangeSrc[0], and multiA share multiB, then
// calls through the other variable of each.
func Alias() {
	for _, ranged = range rangeSrc {
	}
	rangeSrc[0]["a"]()
	multiA, multiB = two()
	multiA["a"]()
	initA["a"]()
}

// A nested store is into the storage that the outer element holds, which
// can be another variable's.
var (
	nestedInner = []func(){nil}
	nested      = [][]func(){nestedInner}
)

func init() { nested[0][0] = inNested }

func inNested() {}

// CallNested calls through the inner variable.
func CallNested() { nestedInner[0]() }

// GetChecked gets an element and calls it.
func GetChecked() {
	if f, ok := gotten["a"]; ok {
		f()
	}
}

var gotten = map[string]func(){}

func init() { gotten["a"] = inGotten }

func inGotten() {}

// A call before a conversion or a pure builtin in an initializer still runs.
var _ = []int{sideEffect(), len("x"), int(0)}

func sideEffect() int { fromSideEffect(); return 0 }

func fromSideEffect() {}
