package analyzer

import "testing"

func TestParseWaiver(t *testing.T) {
	t.Parallel()

	tests := []struct {
		text             string
		category, reason string
		ok, invalid      bool
	}{
		{text: "//fipsy:waive non-security Content-MD5 header", category: "non-security", reason: "Content-MD5 header", ok: true},
		{text: "//fipsy:waive\tprotocol \t RFC 6455 ", category: "protocol", reason: "RFC 6455", ok: true},
		{text: "//fipsy:waive", ok: true, invalid: true},
		{text: "//fipsy:waive   ", ok: true, invalid: true},
		{text: "//fipsy:waive legacy", category: "legacy", ok: true, invalid: true},
		{text: "//fipsy:waive cosmetic reasons", category: "cosmetic", reason: "reasons", ok: true, invalid: true},
		{text: "// fipsy:waive legacy spaced"},
		{text: "//fipsy:waiver legacy longer"},
		{text: "/*fipsy:waive legacy block*/"},
	}
	for _, tt := range tests {
		category, reason, ok, invalid := parseWaiver(tt.text)
		if category != tt.category || reason != tt.reason || ok != tt.ok || (invalid != "") != tt.invalid {
			t.Errorf("parseWaiver(%q) = %q, %q, %t, %q; want %q, %q, %t, invalid %t",
				tt.text, category, reason, ok, invalid, tt.category, tt.reason, tt.ok, tt.invalid)
		}
	}
}
