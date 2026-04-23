package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
		check   func(t *testing.T, cfg *Config)
	}{
		{
			name: "full_config",
			path: "testdata/full.yaml",
			check: func(t *testing.T, cfg *Config) {
				assert.Equal(t, "default.example.com:443", cfg.Default.Endpoint)
				assert.Equal(t, "/etc/certs/ca.pem", cfg.Default.TLS.CACert)
				assert.Equal(t, "/etc/certs/client.pem", cfg.Default.TLS.ClientCert)
				assert.Equal(t, "/etc/certs/client.key", cfg.Default.TLS.ClientKey)
				assert.False(t, cfg.Default.TLS.Insecure)
				assert.True(t, cfg.Default.Auth.Enabled)
				assert.Equal(t, "default-token", cfg.Default.Auth.Token)
				assert.Equal(t, "30s", cfg.Default.Timeout)
				assert.NotNil(t, cfg.KeyManagement)
				assert.NotNil(t, cfg.Crypto)
				assert.NotNil(t, cfg.CryptoPolicy)
				assert.NotNil(t, cfg.Discovery)
				assert.NotNil(t, cfg.KeyEstablishment)
				assert.NotNil(t, cfg.Provider)
				assert.NotNil(t, cfg.StreamingCrypto)
			},
		},
		{
			name: "partial_config_absent_services_are_nil",
			path: "testdata/partial.yaml",
			check: func(t *testing.T, cfg *Config) {
				assert.NotNil(t, cfg.KeyManagement)
				assert.NotNil(t, cfg.Crypto)
				assert.Nil(t, cfg.CryptoPolicy)
				assert.Nil(t, cfg.Discovery)
				assert.Nil(t, cfg.KeyEstablishment)
				assert.Nil(t, cfg.Provider)
				assert.Nil(t, cfg.StreamingCrypto)
			},
		},
		{
			name:    "missing_file",
			path:    "testdata/nonexistent.yaml",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Load(tt.path)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			tt.check(t, cfg)
		})
	}
}

func TestResolve(t *testing.T) {
	cfg, err := Load("testdata/full.yaml")
	require.NoError(t, err)

	tests := []struct {
		name     string
		override *ServiceOverride
		wantNil  bool
		check    func(t *testing.T, svc *Service)
	}{
		{
			name:    "nil_override_returns_nil",
			wantNil: true,
		},
		{
			name:     "empty_override_inherits_all_defaults",
			override: cfg.KeyManagement,
			check: func(t *testing.T, svc *Service) {
				assert.Equal(t, "default.example.com:443", svc.Endpoint)
				assert.Equal(t, "/etc/certs/ca.pem", svc.TLS.CACert)
				assert.True(t, svc.Auth.Enabled)
				assert.Equal(t, "default-token", svc.Auth.Token)
				assert.Equal(t, "30s", svc.Timeout)
			},
		},
		{
			name:     "endpoint_override_inherits_tls_and_auth",
			override: cfg.Crypto,
			check: func(t *testing.T, svc *Service) {
				assert.Equal(t, "crypto.example.com:443", svc.Endpoint)
				assert.Equal(t, "/etc/certs/ca.pem", svc.TLS.CACert)
				assert.True(t, svc.Auth.Enabled)
				assert.Equal(t, "default-token", svc.Auth.Token)
			},
		},
		{
			name:     "auth_override_replaces_auth_only",
			override: cfg.CryptoPolicy,
			check: func(t *testing.T, svc *Service) {
				assert.Equal(t, "default.example.com:443", svc.Endpoint)
				assert.Equal(t, "/etc/certs/ca.pem", svc.TLS.CACert)
				assert.False(t, svc.Auth.Enabled)
				assert.Equal(t, "", svc.Auth.Token)
			},
		},
		{
			name:     "full_override_replaces_all_fields",
			override: cfg.Discovery,
			check: func(t *testing.T, svc *Service) {
				assert.Equal(t, "discovery.example.com:443", svc.Endpoint)
				assert.True(t, svc.TLS.Insecure)
				assert.False(t, svc.Auth.Enabled)
				assert.Equal(t, "5s", svc.Timeout)
			},
		},
		{
			name:     "timeout_override_only",
			override: cfg.KeyEstablishment,
			check: func(t *testing.T, svc *Service) {
				assert.Equal(t, "default.example.com:443", svc.Endpoint)
				assert.Equal(t, "60s", svc.Timeout)
				assert.True(t, svc.Auth.Enabled)
			},
		},
		{
			name:     "streaming_crypto_endpoint_override",
			override: cfg.StreamingCrypto,
			check: func(t *testing.T, svc *Service) {
				assert.Equal(t, "streaming.example.com:443", svc.Endpoint)
				assert.True(t, svc.Auth.Enabled)
				assert.Equal(t, "30s", svc.Timeout)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := cfg.Resolve(tt.override)
			if tt.wantNil {
				assert.Nil(t, svc)
				return
			}
			require.NotNil(t, svc)
			tt.check(t, svc)
		})
	}
}

func TestResolve_PartialConfig(t *testing.T) {
	cfg, err := Load("testdata/partial.yaml")
	require.NoError(t, err)

	tests := []struct {
		name     string
		override *ServiceOverride
		wantNil  bool
		check    func(t *testing.T, svc *Service)
	}{
		{
			name:     "key_management_inherits_default",
			override: cfg.KeyManagement,
			check: func(t *testing.T, svc *Service) {
				assert.Equal(t, "default.example.com:443", svc.Endpoint)
				assert.Equal(t, "/etc/certs/ca.pem", svc.TLS.CACert)
				assert.True(t, svc.Auth.Enabled)
			},
		},
		{
			name:     "crypto_overrides_endpoint",
			override: cfg.Crypto,
			check: func(t *testing.T, svc *Service) {
				assert.Equal(t, "crypto.example.com:443", svc.Endpoint)
				assert.True(t, svc.Auth.Enabled)
				assert.Equal(t, "my-token", svc.Auth.Token)
			},
		},
		{
			name:    "absent_discovery_resolves_nil",
			wantNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var override *ServiceOverride
			if !tt.wantNil {
				override = tt.override
			}
			svc := cfg.Resolve(override)
			if tt.wantNil {
				assert.Nil(t, svc)
				return
			}
			require.NotNil(t, svc)
			tt.check(t, svc)
		})
	}
}
