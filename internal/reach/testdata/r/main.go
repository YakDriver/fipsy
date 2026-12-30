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
	lib.Asm()
	lib.SetTransport()
	fmt.Println(lib.MakeShadow())
	lib.LineA()
	lib.RunRegistry()
	lib.Replace()
	lib.Modes()
	lib.Guarded()
	lib.ShadowPanic()
	lib.Goto(false)
	lib.Short()
	lib.RunLit()
	lib.StoreGuarded()
	fmt.Println(lib.Outer{})
	_, _ = json.Marshal([]lib.Ptr{{}})
	lib.Wrap(lib.Generic{})
	_ = lib.Factory()
	lib.Declared()
	lib.ReadElems()
	lib.Check()
	lib.Alias()
	lib.CallNested()
	lib.GetChecked()
	_, _ = (&lib.Ptr{}).MarshalJSON()
}
