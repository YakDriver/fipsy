package testonly

import (
	"crypto/hmac"
	"crypto/sha1"
	"testing"
)

func TestSHA1(t *testing.T) {
	if _, err := sha1.New().Write([]byte(Name())); err != nil {
		t.Fatal(err)
	}
}

func TestHMAC(t *testing.T) {
	hmac.New(sha1.New, []byte("0123456789abcdef"))
}
