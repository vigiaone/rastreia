// Package seal keeps secrets the panel stores and only the worker reads. The panel seals
// with the worker's public key (NaCl sealed box: X25519 + XSalsa20-Poly1305, an
// anonymous sender); only the private key, which only the worker has, opens them. A
// panel that is broken into can write secrets but not read the ones stored.
package seal

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

// Key is the worker's key pair.
type Key struct {
	Public, Private [32]byte
}

// ParsePrivate reads a private key written as 64 hex characters and derives the public one.
func ParsePrivate(h string) (*Key, error) {
	b, err := hex.DecodeString(strings.TrimSpace(h))
	if err != nil || len(b) != 32 {
		return nil, errors.New("the worker key must be 64 hex characters (32 bytes)")
	}
	k := &Key{}
	copy(k.Private[:], b)
	pub, err := curve25519.X25519(k.Private[:], curve25519.Basepoint)
	if err != nil {
		return nil, fmt.Errorf("worker key: %v", err)
	}
	copy(k.Public[:], pub)
	return k, nil
}

// NewPrivate makes a new private key, as hex.
func NewPrivate() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// PublicHex is the public key as hex (stored in the database for the panel).
func (k *Key) PublicHex() string { return hex.EncodeToString(k.Public[:]) }

// Seal encrypts a secret for the holder of the private key matching pubHex.
func Seal(pubHex, secret string) (string, error) {
	b, err := hex.DecodeString(pubHex)
	if err != nil || len(b) != 32 {
		return "", errors.New("no valid worker public key")
	}
	var pub [32]byte
	copy(pub[:], b)
	out, err := box.SealAnonymous(nil, []byte(secret), &pub, rand.Reader)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(out), nil
}

// Open decrypts a sealed secret (worker only).
func (k *Key) Open(sealed string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return "", errors.New("sealed secret: not base64")
	}
	out, ok := box.OpenAnonymous(nil, b, &k.Public, &k.Private)
	if !ok {
		return "", errors.New("sealed secret: cannot open (sealed for another worker key?)")
	}
	return string(out), nil
}
