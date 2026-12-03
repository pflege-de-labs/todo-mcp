package oauth

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

type payload struct {
	Name string   `json:"name"`
	URIs []string `json:"uris"`
}

func newTestSealer(t *testing.T, fill byte) *Sealer {
	t.Helper()
	s, err := NewSealer(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewSealerKeyLength(t *testing.T) {
	if _, err := NewSealer(make([]byte, 16)); err == nil {
		t.Fatal("want error for 16-byte key")
	}
}

func TestSealRoundTrip(t *testing.T) {
	s := newTestSealer(t, 1)
	in := payload{Name: "n", URIs: []string{"http://localhost:1/cb"}}
	tok, err := s.Seal("client", in, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var out payload
	if err := s.Open("client", tok, &out); err != nil {
		t.Fatal(err)
	}
	if out.Name != in.Name || len(out.URIs) != 1 || out.URIs[0] != in.URIs[0] {
		t.Fatalf("got %+v", out)
	}
	tok2, _ := s.Seal("client", in, time.Minute)
	if tok == tok2 {
		t.Fatal("nonce reused")
	}
}

func TestOpenRejects(t *testing.T) {
	s := newTestSealer(t, 1)
	tok, _ := s.Seal("client", payload{Name: "n"}, time.Minute)
	raw, _ := base64.RawURLEncoding.DecodeString(tok)
	flipped := append([]byte(nil), raw...)
	flipped[len(flipped)-1] ^= 1
	cases := map[string]struct {
		s    *Sealer
		kind string
		tok  string
	}{
		"wrong kind": {s, "tx", tok},
		"flipped":    {s, "client", base64.RawURLEncoding.EncodeToString(flipped)},
		"other key":  {newTestSealer(t, 2), "client", tok},
		"truncated":  {s, "client", tok[:10]},
		"empty":      {s, "client", ""},
		"not base64": {s, "client", "!!!"},
	}
	for name, c := range cases {
		var out payload
		if err := c.s.Open(c.kind, c.tok, &out); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}
}

func TestOpenExpired(t *testing.T) {
	s := newTestSealer(t, 1)
	now := time.Now()
	s.now = func() time.Time { return now }
	tok, _ := s.Seal("code", payload{}, time.Minute)
	s.now = func() time.Time { return now.Add(2 * time.Minute) }
	var out payload
	if err := s.Open("code", tok, &out); !errors.Is(err, ErrExpired) {
		t.Fatalf("got %v, want ErrExpired", err)
	}
}

func TestOpenAuthenticatesBeforeDecoding(t *testing.T) {
	s := newTestSealer(t, 1)
	// valid base64, plausible length, garbage ciphertext
	tok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte("{"), 64))
	if err := s.Open("client", tok, new(payload)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}
