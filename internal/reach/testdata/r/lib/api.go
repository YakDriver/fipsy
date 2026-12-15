package lib

import "crypto/fips140"

// The exported API, for TestExported. main reaches none of it.

func APIFunc() { apiHelper() }

func apiHelper() {}

// APIType's unexported method and its field's type are reachable through
// the type, as an importer could reach them by reflection.
type APIType struct{ f apiField }

func (APIType) Method() {}

func (APIType) method() {}

type apiField struct{}

func (apiField) String() string { return "" }

var APIVar = apiStored

func apiStored() {}

// APIIface has no code.
type APIIface interface{ M() }

type APIAlias = apiAliased

type apiAliased struct{}

func (apiAliased) Aliased() {}

func notAPI() {}

// APIGuarded's skipped statements are reachable from the exported API:
// the importer chooses the mode.
func APIGuarded() {
	if fips140.Enabled() {
		return
	}
	apiSkipped()
}

func apiSkipped() {}

// Types an importer gets only through a signature, a variable's declared
// type, or an alias.

func APINew() (v apiReturned) { return }

type apiReturned struct{}

func (apiReturned) Returned() {}

var APIDefault apiDeclared

type apiDeclared struct{}

func (apiDeclared) Declared() {}

type APIPtrAlias = *apiPointed

type apiPointed struct{}

func (*apiPointed) Pointed() {}

// Types an importer gets through an interface method or a constant.

type APINext interface{ Next() apiNexted }

type apiNexted struct{}

func (apiNexted) Nexted() {}

func APIAnon() interface{ Anon() apiAnoned } { return nil }

type apiAnoned struct{}

func (apiAnoned) Anoned() {}

type apiConst int

func (apiConst) Consted() {}

const APIConst apiConst = 0

// Interfaces an importer gets to through an API type's field or method.

type APIHolder struct{ X apiHidden }

type apiHidden interface{ Next() apiHeld }

type apiHeld struct{}

func (apiHeld) Held() {}

type APIMaker struct{}

func (APIMaker) Make() apiMade { return nil }

type apiMade interface{ Made() apiMadeT }

type apiMadeT struct{}

func (apiMadeT) MadeT() {}

// Types an importer gets through a type parameter's constraint.

func APIGeneric[T interface{ Next() apiConstrained }]() (v T) { return }

type apiConstrained struct{}

func (apiConstrained) Constrained() {}

type APIBox[T interface{ apiBoxed | int }] struct{ v T }

type apiBoxed struct{}

func (apiBoxed) Boxed() {}

// A generic alias's constraint.

type APIGenericAlias[T interface{ Next() apiAliasConstrained }] = struct{ Value T }

type apiAliasConstrained struct{}

func (apiAliasConstrained) AliasConstrained() {}
