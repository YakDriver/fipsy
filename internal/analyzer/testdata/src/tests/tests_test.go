package tests

import (
	"crypto/md5"
	"testing"
)

func TestSum(t *testing.T) {
	md5.Sum(nil) // want `crypto/md5.Sum \(outside-module\)`
}
