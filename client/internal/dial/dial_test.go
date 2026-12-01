package dial

import (
	"testing"

	"github.com/agile-crypto/citius-go-sdk/client/config"
	"github.com/agile-crypto/citius-go-sdk/client/internal/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test: Check that Connect fails when TLS.ServerName is not set in the config.
// Test: Check that Connect fails when TLS.MinVersion is set to an unsupported value in the config.
// Test: Check that TLS.MinVersion default to 1.2 when not specified in the config.

func TestConnect_InvalidConfig(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.ServiceConfig
	}{
		{
			name: "client_cert_without_key",
			cfg: config.ServiceConfig{
				Endpoint: "localhost:5000",
				TLS:      config.TLSConfig{ServerName: "localhost", ClientCert: "testdata/client_cert.pem"},
			},
		},
		{
			name: "client_key_without_cert",
			cfg: config.ServiceConfig{
				Endpoint: "localhost:5000",
				TLS:      config.TLSConfig{ServerName: "localhost", ClientKey: "testdata/client_key.pem"},
			},
		},
		{
			name: "negative_timeout",
			cfg: config.ServiceConfig{
				Endpoint: "localhost:5000",
				TLS:      config.TLSConfig{Insecure: true},
				Timeout:  "-5s",
			},
		},
		{
			name: "unparsable_timeout",
			cfg: config.ServiceConfig{
				Endpoint: "localhost:5000",
				TLS:      config.TLSConfig{Insecure: true},
				Timeout:  "soon",
			},
		},
		{
			name: "missing_server_name",
			cfg: config.ServiceConfig{
				Endpoint: "localhost:5000",
			},
		},
		{
			name: "unsupported_min_version",
			cfg: config.ServiceConfig{
				Endpoint: "localhost:5000",
				TLS:      config.TLSConfig{ServerName: "localhost", MinVersion: "1.1"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := Connect(&tt.cfg)
			require.Error(t, err)
			assert.Nil(t, conn)
			var e *errors.Error
			require.True(t, errors.As(err, &e))
			assert.Equal(t, errors.CodeInvalidConfig, e.Code)
		})
	}
}

func TestConnect_ZeroTimeoutIsValid(t *testing.T) {
	conn, err := Connect(&config.ServiceConfig{
		Endpoint: "localhost:5000",
		TLS:      config.TLSConfig{Insecure: true},
		Timeout:  "0s",
	})
	require.NoError(t, err)
	require.NoError(t, conn.Close())
}
