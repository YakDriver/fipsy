package lib

import (
	"net/http"
	_ "unsafe" // for go:linkname
)

func Called() {}

func Uncalled() {}

type inner struct{}

func (inner) String() string { return "" }

// Outer reaches inner.String only through its field.
type Outer struct{ I inner }

type Ptr struct{}

func (*Ptr) MarshalJSON() ([]byte, error) { return nil, nil }

// Registry holds unread, so nothing reaches it.
var Registry = map[string]func(){"v": unread}

func unread() {}

var table = map[string]func(){"t": inTable}

func inTable() {}

// Lookup reads table, which makes what it holds reachable.
func Lookup() { table["t"]() }

// built's initializer calls build, which can call fromBuild.
var built = build(fromBuild)

func build(f func()) func() { f(); return f }

func fromBuild() {}

type Generic struct{}

func (Generic) Method() {}

func Wrap[T any](v T) any { return v }

type Result struct{}

func (Result) Method() {}

type Made struct{}

// Make's result type is reachable through reflection on Made.
func (Made) Make() Result { return Result{} }

func Factory() any { return Made{} }

type Dead struct{}

func (Dead) Method() {}

//go:linkname pushed
func pushed() { fromPushed() }

func fromPushed() {}

var stored = map[string]func(){}

// Store writes inStore into stored, which nothing reads.
func Store() { stored["k"] = inStore }

func inStore() {}

// closures holds a function literal, and nothing reads it.
var closures = map[string]func(){"c": func() { inClosure() }}

func inClosure() {}

// Run calls a function literal where it's written.
func Run() { func() { inCalledLit() }() }

func inCalledLit() {}

// Asm is implemented in asm.s, which calls fromAsm.
func Asm()

func fromAsm() {}

var src = []func(){fromCopy}

var dst = make([]func(), 1)

// The blank initializer copies src into dst, so it runs code.
var _ = copy(dst, src)

func fromCopy() {}

type rt struct{}

func (rt) RoundTrip(*http.Request) (*http.Response, error) { fromRoundTrip(); return nil, nil }

func fromRoundTrip() {}

// SetTransport stores into net/http's variable, which code fipsy has no
// summary of reads.
func SetTransport() { http.DefaultTransport = rt{} }

//go:linkname entry
var entry = func() { fromVarLinkname() }

func fromVarLinkname() {}

// unreadRef holds inUnreadRef, and nothing reads it.
var unreadRef = inUnreadRef

func inUnreadRef() {}

//go:linknamestd pushedStd
func pushedStd() { fromPushedStd() }

func fromPushedStd() {}
