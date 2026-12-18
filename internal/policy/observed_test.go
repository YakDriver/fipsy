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
	// NewGCMWithRandomNonce makes its own nonces, so it can't cause it.
	gcmFuncs := []string{"crypto/cipher.NewGCM", "crypto/cipher.NewGCMWithNonceSize", "crypto/cipher.NewGCMWithTagSize"}
	hpkeFuncs := []string{"crypto/hpke.AES128GCM", "crypto/hpke.AES256GCM", "crypto/hpke.NewAEAD", "crypto/hpke.Open", "crypto/hpke.NewRecipient"}
	tests := []struct {
		module, msg      string
		rules, functions []string
	}{
		// From v1.26.0, HPKE's AES-GCM doesn't use cipher.NewGCM.
		{"v1.26.0", gcm, []string{"gcm-nonce"}, gcmFuncs},
		{"v1.0.0", "open: " + gcm, []string{"gcm-nonce", "hpke-gcm-nonce"}, slices.Concat(gcmFuncs, hpkeFuncs)},
		{"v1.0.0", pbkdf2, []string{"pbkdf2-key"}, []string{"crypto/pbkdf2.Key"}},
		// Security Policy 5581 requires 14 bytes too, so it's a finding.
		{"v1.26.0", pbkdf2, nil, nil},
		// With the module unknown, only a rejection of every module is
		// expected: Security Policy 5581 requires 14-byte PBKDF2 keys.
		{"", pbkdf2, nil, nil},
		{"", gcm, []string{"gcm-nonce"}, gcmFuncs},
		{"v1.26.0", "crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode", nil, nil},
	}
	for _, tt := range tests {
		if rules, fns := policy.ExpectedRejection(tt.module, tt.msg); !slices.Equal(rules, tt.rules) || !slices.Equal(fns, tt.functions) {
			t.Errorf("ExpectedRejection(%q, %q) = %q, %q, want %q, %q", tt.module, tt.msg, rules, fns, tt.rules, tt.functions)
		}
	}
	for _, id := range []string{"gcm-nonce", "hpke-gcm-nonce", "pbkdf2-key"} {
		if r, ok := policy.RuleByID(id); !ok || r.Only == "" {
			t.Errorf("rule %s has no Only field to explain its expected rejection", id)
		}
	}
}
