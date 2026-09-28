package auth

import (
	"context"
	"fmt"
	"os"
	"strings"
)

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

// TokenSource is a TokenProvider that reads a token from a file at the given path.
type TokenSource struct {
	path string
}

// NewTokenSource returns a TokenProvider that reads a token from the given file path.
func NewTokenSource(path string) (*TokenSource, error) {
	// Check file exists
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, fmt.Errorf("token source file does not exist: %s", path)
	}
	return &TokenSource{path: path}, nil
}

func (ts *TokenSource) Token(_ context.Context) (string, error) {
	tokenBytes, err := os.ReadFile(ts.path)
	if err != nil {
		return "", fmt.Errorf("failed to read token from file %s: %w", ts.path, err)
	}
	// Token files commonly end with a newline, which must not be sent in the header.
	return strings.TrimSpace(string(tokenBytes)), nil
}
