package tests_test

import (
	"crypto/sha1"
	"testing"
)

func TestSum(t *testing.T) {
	sha1.Sum(nil) // want `crypto/sha1.Sum \(outside-module\)`
}
