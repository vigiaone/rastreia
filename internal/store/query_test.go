package store

import "testing"

// "no fix" and "partial fix": the PHP case of 2026-12-17 was flagged "no fix" while the vendor
// and trixie already had one and only bookworm was waiting.
func TestRowFixSignals(t *testing.T) {
	cases := []struct {
		name          string
		r             Row
		open, partial bool
	}{
		{"fixed everywhere", Row{Fixed: []string{"8.4.29"}, Debian: []string{"trixie 8.4.29-1~deb13u1"}}, false, false},
		{"nothing known", Row{}, false, false},
		{"source says unfixed, nothing fixed", Row{Unfixed: true}, true, false},
		{"debian waiting everywhere", Row{Debian: []string{"bookworm not yet", "trixie not yet"}}, true, false},
		{"vendor fixed, bookworm waiting", Row{Fixed: []string{"8.4.29"}, Debian: []string{"bookworm not yet", "trixie 8.4.29-1~deb13u1"}}, true, true},
		{"only trixie fixed", Row{Debian: []string{"bookworm not yet", "trixie 8.4.29-1~deb13u1"}}, true, true},
		{"vendor fixed some lines", Row{Unfixed: true, Fixed: []string{"1.2.3"}}, true, true},
	}
	for _, c := range cases {
		if got := c.r.Open(); got != c.open {
			t.Errorf("%s: Open = %v, want %v", c.name, got, c.open)
		}
		if got := c.r.Partial(); got != c.partial {
			t.Errorf("%s: Partial = %v, want %v", c.name, got, c.partial)
		}
	}
}
