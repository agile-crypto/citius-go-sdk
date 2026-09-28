package auth

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTokenSource_TrimsSurroundingWhitespace(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{name: "trailing_newline", content: "example-token\n"},
		{name: "trailing_crlf", content: "example-token\r\n"},
		{name: "surrounding_spaces_and_tabs", content: " \texample-token \t\n"},
		{name: "no_whitespace", content: "example-token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "token")
			require.NoError(t, os.WriteFile(path, []byte(tt.content), 0o600))
			ts, err := NewTokenSource(path)
			require.NoError(t, err)
			tok, err := ts.Token(context.Background())
			require.NoError(t, err)
			require.Equal(t, "example-token", tok)
		})
	}
}
