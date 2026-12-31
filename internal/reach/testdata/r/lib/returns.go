package lib

import (
	"crypto/fips140"
	_ "unsafe" // for go:linkname

	"r/ret2"
)

func leafCaller()   {}
func leafStored()   {}
func leafRead()     {}
func leafArg()      {}
func leafKept()     {}
func leafNested()   {}
func leafValue()    {}
func leafMethod()   {}
func leafLinked()   {}
func leafExported() {}
func leafGuarded()  {}
func leafGeneric()  {}
func leafGeneric2() {}
func leafNamed()    {}
func leafPairA()    {}
func leafPairB()    {}
func leafTaken()    {}
func leafSkipped()  {}

var (
	retTable  = map[string]func(){}
	retRead   = map[string]func(){}
	retNested = map[string]func() func(){}
)

func returnsStored() func() { return func() { leafStored() } }

func returnsRead() func() { return func() { leafRead() } }

func returnsArg() func() { return func() { leafArg() } }

func retWrap(f func()) func() { return f }

// returnsKept's literal is a local variable's before it's returned.
func returnsKept() func() {
	f := func() { leafKept() }
	return f
}

// The inner literal is the outer one's to return.
func returnsNested() func() func() {
	return func() func() { return func() { leafNested() } }
}

func init() {
	retTable["stored"] = returnsStored()
	retRead["read"] = returnsRead()
	// returnsArg's result goes to retWrap, which init calls.
	retTable["arg"] = retWrap(returnsArg())
	retTable["kept"] = returnsKept()
	retNested["nested"] = returnsNested()
	retRead["guarded"] = returnsGuarded()
	retTable["generic"] = returnsGeneric[int]()
	retTable["generic2"] = returnsGeneric2[int, string]()
	retTable["named"] = returnsNamed()
	retTable["ret2"] = ret2.Returns()
	if fips140.Enabled() {
		retRead["taken"] = returnsTaken()
	} else {
		retRead["skipped"] = returnsSkipped()
	}
}

// retPairA holds both results' storage: retPairB's initializer refers to
// it.
var retPairA, retPairB = returnsPair()

func returnsPair() (func(), func()) {
	return func() { leafPairA() }, func() { leafPairB() }
}

// ReadPairB calls what retPairB holds.
func ReadPairB() { retPairB() }

func returnsTaken() func() { return func() { leafTaken() } }

func returnsSkipped() func() { return func() { leafSkipped() } }

// CallRet2 calls what ret2.ReturnsCalled returns.
func CallRet2() { ret2.ReturnsCalled()() }

func returnsGeneric[T any]() func() { return func() { leafGeneric() } }

func returnsGeneric2[A, B any]() func() { return func() { leafGeneric2() } }

// returnsNamed's deferred call runs what it returns before the caller gets
// it.
func returnsNamed() (f func()) {
	defer func() { f() }()
	return func() { leafNamed() }
}

// returnsGuarded returns its literal only outside FIPS 140-3 mode.
func returnsGuarded() func() {
	if fips140.Enabled() {
		return nil
	}
	return func() { leafGuarded() }
}

// ReadReturned calls what init stored in retRead.
func ReadReturned() { retRead["read"]() }

func returnsCaller() func() { return func() { leafCaller() } }

// ReturnCaller calls what returnsCaller returns.
func ReturnCaller() { returnsCaller()() }

func returnsValue() func() { return func() { leafValue() } }

// ReturnValue calls returnsValue through a function value.
func ReturnValue() {
	f := returnsValue
	f()()
}

type retT struct{}

func (retT) returns() func() { return func() { leafMethod() } }

// ReturnMethod calls returns through a method value.
func ReturnMethod() {
	m := retT{}.returns
	m()()
}

//go:linkname returnsLinked
func returnsLinked() func() { return func() { leafLinked() } }

// ReturnsExported is an exported API's root, whose importer gets what it
// returns.
func ReturnsExported() func() { return func() { leafExported() } }

func leafShared() {}

// ReturnsShared's literal and sharedHelper both call leafShared, which
// sharedHelper is fewer steps from.
func ReturnsShared() func() { return func() { leafShared() } }

// CallsShared calls sharedHelper.
func CallsShared() { sharedHelper() }

func sharedHelper() { leafShared() }
