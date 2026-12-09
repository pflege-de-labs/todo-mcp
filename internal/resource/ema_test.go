package resource

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/auth"
)

// fakeOpener accepts only the token "good" of kind EMAKind.
type fakeOpener struct{ oid string }

func (f fakeOpener) Open(kind, token string, v any) error {
	if kind != EMAKind || token != "good" {
		return errors.New("invalid")
	}
	*v.(*EMAToken) = EMAToken{OID: f.oid, Exp: 1}
	return nil
}

func TestEMAVerifier(t *testing.T) {
	next := func(context.Context, string, *http.Request) (*auth.TokenInfo, error) {
		return &auth.TokenInfo{UserID: "entra", Extra: map[string]any{"raw": "x"}}, nil
	}
	ti, err := EMAVerifier(fakeOpener{oid: "o1"}, next)(context.Background(), "good", nil)
	if err != nil || EMAUser(ti) != "o1" || ti.UserID != "o1" || RawToken(ti) != "" {
		t.Fatalf("%+v %v", ti, err)
	}
	// Anything the sealer rejects, or a sealed token without a user, goes to the Entra verifier.
	for _, tc := range []struct{ tok, oid string }{{"other", "o1"}, {"good", ""}} {
		ti, err := EMAVerifier(fakeOpener{oid: tc.oid}, next)(context.Background(), tc.tok, nil)
		if err != nil || ti.UserID != "entra" || EMAUser(ti) != "" {
			t.Fatalf("%s: %+v %v", tc.tok, ti, err)
		}
	}
	if EMAUser(nil) != "" {
		t.Fatal("nil")
	}
}
