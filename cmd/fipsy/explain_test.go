package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/policy"
)

// TestExplain_everyRule explains every rule fipsy rules lists, and the
// waiver problems, in text and JSON.
func TestExplain_everyRule(t *testing.T) {
	t.Parallel()

	var listed bytes.Buffer
	if err := run([]string{"rules"}, &listed, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	var rules rulesReport
	if err := json.Unmarshal(listed.Bytes(), &rules); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, b := range rules.Build {
		ids = append(ids, b.ID)
	}
	for _, u := range slices.Concat(rules.Uses, rules.Linked) {
		ids = append(ids, u.ID)
	}
	for _, w := range policy.WaiverRules {
		ids = append(ids, w.ID)
	}
	for _, c := range rules.Run {
		ids = append(ids, c.ID)
	}
	ids = append(ids, policy.RuleModuleRequired)

	for _, id := range ids {
		var text, js bytes.Buffer
		if err := run([]string{"explain", id}, &text, &bytes.Buffer{}); err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		if !strings.HasPrefix(text.String(), id+" (") || !strings.Contains(text.String(), "\nCovers: ") {
			t.Errorf("%s: text = %q", id, text.String())
		}
		if err := run([]string{"explain", "--format", "json", id}, &js, &bytes.Buffer{}); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		var r explainReport
		if err := json.Unmarshal(js.Bytes(), &r); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if r.ID != id || r.Covers == "" || len(r.Evidence) == 0 || r.Waiver != nil && r.Waiver.Source == "" {
			t.Errorf("%s: JSON = %+v", id, r)
		}
		if n := btoi(r.Rule != nil) + btoi(r.Build != nil) + btoi(r.Waiver != nil) + btoi(r.Run != nil); n != 1 {
			t.Errorf("%s: %d of rule, build, waiver, and run set, want 1", id, n)
		}
		// Only a use in source, other than an approved one, can be waived.
		canWaive := r.Rule != nil && r.Rule.Class != policy.ClassApproved && slices.Contains(r.Evidence, policy.EvidenceReferenced)
		if (r.Waive != nil) != canWaive {
			t.Errorf("%s: waive = %+v, want it %v", id, r.Waive, canWaive)
		}
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestExplain(t *testing.T) {
	t.Parallel()

	tests := []struct {
		id       string
		evidence []string
		want     []string
	}{
		{
			id:       "md5",
			evidence: []string{"referenced", "linked"},
			want:     []string{"Covers: Every function of crypto/md5. Also uses of (crypto.Hash).New", "Fails: blake2b, blake2s, md4, md5, ripemd160, sha1. Unresolved: hash-unknown.", "Fix: Use SHA-256", `uses     = ["crypto/md5.<function>"]`},
		},
		{
			id:       "c-crypto",
			evidence: []string{"linked"},
			want:     []string{"Covers: C symbols whose names start with EVP_"},
		},
		{
			id:       "hmac-5581",
			evidence: []string{"referenced"},
			want: []string{
				"Checks, where every argument of a function value, such as f := hmac.New, is unresolved:\n  - hash (crypto/hmac.New): A constructor of SHA-2 or SHA-3",
				"  - key (crypto/hmac.New): At least 14 bytes (112 bits)",
				"    Fails: hmac-key, key-math-rand, key-constant. Unresolved: hmac-unknown.\n",
				"Not approved, even when every check passes, if:\n  - fipsy doesn't know the target's module.",
			},
		},
		{
			id:       "pbkdf2-5247",
			evidence: []string{"referenced"},
			want:     []string{"  - key length (crypto/pbkdf2.Key): At least 14,", "    Otherwise: unassessed.\n"},
		},
		{
			id:       "fips-mode-off",
			evidence: []string{"declared"},
			want:     []string{"fips-mode-off (build check, fail): DefaultGODEBUG turns FIPS 140-3 mode on.\n", "Fix: Add `godebug fips140=on` to go.mod"},
		},
		{
			id:       "waiver-unused",
			evidence: []string{"referenced"},
			want:     []string{"waiver-unused (waiver problem, fails a scan): ", "  Source: https://yakdriver.github.io/fipsy/waivers.html#waiver-problems\n"},
		},
		{
			id:       "gcm-nonce",
			evidence: []string{"referenced"},
			want:     []string{"  - the AEAD (crypto/cipher.NewGCM, crypto/cipher.NewGCMWithNonceSize, crypto/cipher.NewGCMWithTagSize): Only decrypts", `uses     = ["crypto/cipher.NewGCM"]`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			t.Parallel()

			r, err := explain(tt.id)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(r.Evidence, tt.evidence) {
				t.Errorf("evidence = %q, want %q", r.Evidence, tt.evidence)
			}
			var b bytes.Buffer
			if err := r.text(&b); err != nil {
				t.Fatal(err)
			}
			for _, w := range tt.want {
				if !strings.Contains(b.String(), w) {
					t.Errorf("text doesn't contain %q:\n%s", w, b.String())
				}
			}
		})
	}
}

func TestExplain_unknown(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"hmac-kye": `no rule "hmac-kye". Close matches: hmac-key`,
		"ecdh":     "Close matches: ecdh-x25519, ecdh-5581, ecdh-5247, ecb",
		"zzzzzzzz": `no rule "zzzzzzzz". fipsy rules lists them`,
		"":         `no rule "". fipsy rules lists them`,
	}
	for id, want := range tests {
		_, err := explain(id)
		if !errors.Is(err, errUsage) || !strings.Contains(err.Error(), want) {
			t.Errorf("explain(%q) = %v, want a usage error containing %q", id, err, want)
		}
	}
}

func TestEditDistance(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		a, b string
		want int
	}{
		{"", "", 0}, {"", "abc", 3}, {"abc", "", 3}, {"hmac-key", "hmac-key", 0},
		{"hmac-kye", "hmac-key", 2}, {"md4", "md5", 1}, {"sha1", "sha3-5581", 5},
	} {
		if got := editDistance(tt.a, tt.b); got != tt.want {
			t.Errorf("editDistance(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}
