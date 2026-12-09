package ema

import "context"

// Service verifies an assertion and finds its Entra user.
type Service struct {
	V *Verifier
	D *Directory
}

func (s *Service) Exchange(ctx context.Context, assertion, clientID string) (oid, sub string, err error) {
	a, err := s.V.Verify(ctx, assertion, clientID)
	if err != nil {
		return "", "", err
	}
	oid, err = s.D.Resolve(ctx, a.Email)
	return oid, a.Sub, err
}
