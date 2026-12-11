package lib

import (
	"crypto/sha1"
	"testing"
)

func TestSum(t *testing.T) {
	sha1.Sum(nil)
}
