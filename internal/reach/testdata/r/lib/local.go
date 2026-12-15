package lib

// uncalledLocal declares a type named Shadow before the package-level one
// is summarized.
func uncalledLocal() any {
	type Shadow struct{}
	return Shadow{}
}

// Shadow's field has a String method that reflection can call.
type Shadow struct{ f field }

type field struct{}

func (field) String() string { fromField(); return "" }

func fromField() {}

// MakeShadow returns the package-level Shadow.
func MakeShadow() any { return Shadow{} }
