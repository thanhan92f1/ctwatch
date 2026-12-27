package ctwatch

import "testing"

func TestPunycodeDecode(t *testing.T) {
	cases := map[string]string{
		"bcher-kva":  "b\u00fccher",
		"mnchen-3ya": "m\u00fcnchen",
		// The well-known homograph of "apple" in Cyrillic letters.
		"80ak6aa92e": "\u0430\u0440\u0440\u04cf\u0435",
		// Only basic code points followed by the delimiter.
		"abc-": "abc",
		"":     "",
	}
	for in, want := range cases {
		got, err := punycodeDecode(in)
		if err != nil {
			t.Errorf("punycodeDecode(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("punycodeDecode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPunycodeDecodeErrors(t *testing.T) {
	for _, in := range []string{"abc-!", "-", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz9", "b\u00fc-kva", "99999999999"} {
		if got, err := punycodeDecode(in); err == nil {
			t.Errorf("punycodeDecode(%q) = %q, want error", in, got)
		}
	}
}
