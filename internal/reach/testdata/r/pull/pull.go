// Package pull names r/lib's pulledElems in a linkname, so it can replace
// it with storage of its own.
package pull

import _ "unsafe" // for go:linkname

//go:linkname pulled r/lib.pulledElems
var pulled map[string]func()
