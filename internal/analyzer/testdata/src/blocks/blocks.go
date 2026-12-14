// Package blocks has uses that TestAnalyzer_blocks waives with waiver
// blocks.
package blocks

import (
	"crypto/md5"
	"crypto/sha1"
)

func uses(b []byte) {
	// md5-sum and pkg-md5 both match. The first block waives it.
	md5.Sum(b)
	sha1.Sum(b) // want `Waiver "sha1-old" expired on 2026-01-01` `crypto/sha1.Sum \(outside-module\)`
	//fipsy:waive protocol the comment is closer to the code, so it wins
	md5.New()
}
