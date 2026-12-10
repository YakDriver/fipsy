// Command fipsy gathers evidence about how a Go program uses cryptography and
// compares it with a FIPS 140-3 policy.
package main

import (
	"fmt"
	"os"
	"runtime/debug"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println(version())
		return
	}
	fmt.Fprintln(os.Stderr, "usage: fipsy version")
	os.Exit(2)
}

func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Version == "" {
		return "fipsy (devel)"
	}
	return "fipsy " + info.Main.Version
}
