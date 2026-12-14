package main

import (
	"encoding/json"
	"fmt"

	"r/lib"
)

func main() {
	lib.Called()
	lib.Lookup()
	lib.Store()
	lib.Run()
	fmt.Println(lib.Outer{})
	_, _ = json.Marshal([]lib.Ptr{{}})
	lib.Wrap(lib.Generic{})
	_ = lib.Factory()
}
