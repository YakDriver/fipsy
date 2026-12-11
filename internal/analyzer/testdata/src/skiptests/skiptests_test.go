package skiptests

import (
	"crypto/md5"
	"testing"
)

func TestSum(t *testing.T) {
	md5.Sum(nil)
}
