// Command md5 links crypto/md5 behind a condition that's false at run time.
package main

import (
	"crypto/md5"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) > 5 {
		fmt.Printf("%x\n", md5.Sum([]byte(os.Args[1])))
	}
}
