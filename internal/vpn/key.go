package vpn

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
)

// Key is a WireGuard (X25519) private or public key.
type Key [32]byte

var errKey = errors.New("must be a WireGuard key (44 characters, base64)")

// NewPrivateKey generates a private key.
func NewPrivateKey() (Key, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Key{}, err
	}
	return Key(k.Bytes()), nil
}

// ParseKey reads the base64 form used by WireGuard configurations.
func ParseKey(s string) (Key, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != len(Key{}) || Key(b) == (Key{}) {
		return Key{}, errKey
	}
	return Key(b), nil
}

// Public returns the public key of a private key.
func (k Key) Public() (Key, error) {
	p, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		return Key{}, err
	}
	return Key(p.PublicKey().Bytes()), nil
}

func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }
