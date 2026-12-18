package policy_test

import (
	"slices"
	"testing"

	"github.com/YakDriver/fipsy/internal/policy"
)

func TestExpectedRejection(t *testing.T) {
	t.Parallel()

	gcm := "crypto/cipher: use of GCM with arbitrary IVs is not allowed in FIPS 140-only mode, use NewGCMWithRandomNonce"
	pbkdf2 := "crypto/pbkdf2: use of keys shorter than 112 bits is not allowed in FIPS 140-only mode"
	tests := []struct {
		module, msg string
		want        []string
	}{
		{"v1.26.0", gcm, []string{"gcm-nonce", "hpke-gcm-nonce"}},
		{"v1.0.0", "open: " + gcm, []string{"gcm-nonce", "hpke-gcm-nonce"}},
		{"v1.0.0", pbkdf2, []string{"pbkdf2-key"}},
		// Security Policy 5581 requires 14 bytes too, so it's a finding.
		{"v1.26.0", pbkdf2, nil},
		// With the module unknown, every rejection is expected.
		{"", pbkdf2, []string{"pbkdf2-key"}},
		{"v1.26.0", "crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode", nil},
	}
	for _, tt := range tests {
		if got := policy.ExpectedRejection(tt.module, tt.msg); !slices.Equal(got, tt.want) {
			t.Errorf("ExpectedRejection(%q, %q) = %q, want %q", tt.module, tt.msg, got, tt.want)
		}
	}
	for _, id := range []string{"gcm-nonce", "hpke-gcm-nonce", "pbkdf2-key"} {
		if r, ok := policy.RuleByID(id); !ok || r.Only == "" {
			t.Errorf("rule %s has no Only field to explain its expected rejection", id)
		}
	}
}
