// Package oauth holds the stateless sealing and redirect-validation primitives of the proxy.
package oauth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

var (
	ErrInvalid = errors.New("invalid sealed value")
	ErrExpired = errors.New("sealed value expired")
)

// Sealer encrypts and authenticates values with AES-256-GCM.
type Sealer struct {
	gcm cipher.AEAD
	now func() time.Time // injectable for expiry tests
}

func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, errors.New("sealer key must be 32 bytes")
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return &Sealer{gcm: gcm, now: time.Now}, nil
}

type envelope struct {
	K string          `json:"k"`
	V json.RawMessage `json:"v"`
	E int64           `json:"e"`
}

func (s *Sealer) Seal(kind string, v any, ttl time.Duration) (string, error) {
	inner, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(envelope{K: kind, V: inner, E: s.now().Add(ttl).Unix()})
	if err != nil {
		return "", err
	}
	nonce := make([]byte, s.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(s.gcm.Seal(nonce, nonce, b, nil)), nil
}

func (s *Sealer) Open(kind, token string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) < s.gcm.NonceSize() {
		return ErrInvalid
	}
	n := s.gcm.NonceSize()
	b, err := s.gcm.Open(nil, raw[:n], raw[n:], nil)
	if err != nil {
		return ErrInvalid
	}
	var env envelope
	if json.Unmarshal(b, &env) != nil || env.K != kind {
		return ErrInvalid
	}
	if s.now().Unix() > env.E {
		return ErrExpired
	}
	if json.Unmarshal(env.V, v) != nil {
		return ErrInvalid
	}
	return nil
}
