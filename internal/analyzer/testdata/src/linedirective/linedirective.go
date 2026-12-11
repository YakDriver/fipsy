//line original_test.go:1
package linedirective

import "crypto/md5"

func sum() { md5.Sum(nil) } // want `crypto/md5.Sum \(outside-module\)`
