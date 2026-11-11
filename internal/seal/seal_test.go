package seal

import (
	"strings"
	"testing"
)

func TestSealOpen(t *testing.T) {
	h, err := NewPrivate()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParsePrivate(h)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Seal(k.PublicHex(), "nvd-key-123")
	if err != nil || strings.Contains(s, "nvd-key-123") {
		t.Fatalf("%q %v", s, err)
	}
	if got, err := k.Open(s); err != nil || got != "nvd-key-123" {
		t.Fatalf("%q %v", got, err)
	}
	other, _ := NewPrivate()
	o, _ := ParsePrivate(other)
	if _, err := o.Open(s); err == nil {
		t.Fatal("another key must not open it")
	}
	s2, _ := Seal(k.PublicHex(), "nvd-key-123")
	if s2 == s {
		t.Fatal("each seal is different (ephemeral key)")
	}
	if _, err := ParsePrivate("abc"); err == nil {
		t.Fatal("short key")
	}
	if _, err := Seal("zz", "x"); err == nil {
		t.Fatal("bad public key")
	}
}

func TestBound(t *testing.T) {
	h, _ := NewPrivate()
	k, _ := ParsePrivate(h)
	s, _ := SealBound(k.PublicHex(), "tok", "mastodon|token|https://bolha.us")
	if v, err := k.OpenBound(s, "mastodon|token|https://bolha.us"); err != nil || v != "tok" {
		t.Fatal(v, err)
	}
	if _, err := k.OpenBound(s, "mastodon|token|https://evil.example"); err != ErrBinding {
		t.Fatal("moved to another destination must fail:", err)
	}
	raw, _ := Seal(k.PublicHex(), "tok")
	if _, err := k.OpenBound(raw, "mastodon|token|https://bolha.us"); err != ErrBinding {
		t.Fatal("an unbound seal is refused where a bound one is expected")
	}
}
