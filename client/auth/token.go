package auth

import "context"

// TokenProvider is the extension point for dynamic token acquisition.
// Implementations may perform OAuth2 flows, SPIFFE SVID fetches, or any
// other credential retrieval. Return an empty string to attach no token.
type TokenProvider interface {
	Token(ctx context.Context) (string, error)
}

// StaticToken is a TokenProvider backed by a fixed string.
type StaticToken struct {
	value string
}

// NewStaticToken returns a TokenProvider that always returns the given token.
func NewStaticToken(token string) *StaticToken {
	return &StaticToken{value: token}
}

func (s *StaticToken) Token(_ context.Context) (string, error) {
	return s.value, nil
}
