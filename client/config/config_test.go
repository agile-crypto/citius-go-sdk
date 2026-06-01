package config

import (
	"context"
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
				keyManagementCfg, ok := cfg.Overrides[ServiceKeyManagement]
				require.True(t, ok)
				assert.NotNil(t, keyManagementCfg)
				cryptoCfg, ok := cfg.Overrides[ServiceCrypto]
				require.True(t, ok)
				assert.NotNil(t, cryptoCfg)
				cryptoPolicyCfg, ok := cfg.Overrides[ServiceCryptoPolicy]
				require.True(t, ok)
				assert.NotNil(t, cryptoPolicyCfg)
				discoveryCfg, ok := cfg.Overrides[ServiceDiscovery]
				require.True(t, ok)
				assert.NotNil(t, discoveryCfg)
				keyEstablishmentCfg, ok := cfg.Overrides[ServiceKeyEstablishment]
				require.True(t, ok)
				assert.NotNil(t, keyEstablishmentCfg)
				providerCfg, ok := cfg.Overrides[ServiceProvider]
				require.True(t, ok)
				assert.NotNil(t, providerCfg)
				streamingCryptoCfg, ok := cfg.Overrides[ServiceStreamingCrypto]
				require.True(t, ok)
				assert.NotNil(t, streamingCryptoCfg)
			},
		},
		{
			name: "partial_config_absent_services_are_nil",
			path: "testdata/partial.yaml",
			check: func(t *testing.T, cfg *Config) {
				keyManagementCfg, ok := cfg.Overrides[ServiceKeyManagement]
				require.True(t, ok)
				assert.NotNil(t, keyManagementCfg)
				cryptoCfg, ok := cfg.Overrides[ServiceCrypto]
				require.True(t, ok)
				assert.NotNil(t, cryptoCfg)
				cryptoPolicyCfg, ok := cfg.Overrides[ServiceCryptoPolicy]
				require.False(t, ok)
				assert.Nil(t, cryptoPolicyCfg)
				discoveryCfg, ok := cfg.Overrides[ServiceDiscovery]
				require.False(t, ok)
				assert.Nil(t, discoveryCfg)
				keyEstablishmentCfg, ok := cfg.Overrides[ServiceKeyEstablishment]
				require.False(t, ok)
				assert.Nil(t, keyEstablishmentCfg)
				providerCfg, ok := cfg.Overrides[ServiceProvider]
				require.False(t, ok)
				assert.Nil(t, providerCfg)
				streamingCryptoCfg, ok := cfg.Overrides[ServiceStreamingCrypto]
				require.False(t, ok)
				assert.Nil(t, streamingCryptoCfg)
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
			cfg, err := Load(context.Background(), tt.path)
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
	cfg, err := Load(context.Background(), "testdata/full.yaml")
	require.NoError(t, err)

	tests := []struct {
		name     string
		override Service
		wantErr  bool
		check    func(t *testing.T, svc *ServiceConfig)
	}{
		{
			name:    "missing_service_returns_error",
			wantErr: true,
		},
		{
			name:     "empty_override_inherits_all_defaults",
			override: ServiceKeyManagement,
			check: func(t *testing.T, svc *ServiceConfig) {
				assert.Equal(t, "default.example.com:443", svc.Endpoint)
				assert.Equal(t, "/etc/certs/ca.pem", svc.TLS.CACert)
				assert.True(t, svc.Auth.Enabled)
				assert.Equal(t, "default-token", svc.Auth.Token)
				assert.Equal(t, "30s", svc.Timeout)
			},
		},
		{
			name:     "endpoint_override_inherits_tls_and_auth",
			override: ServiceCrypto,
			check: func(t *testing.T, svc *ServiceConfig) {
				assert.Equal(t, "crypto.example.com:443", svc.Endpoint)
				assert.Equal(t, "/etc/certs/ca.pem", svc.TLS.CACert)
				assert.True(t, svc.Auth.Enabled)
				assert.Equal(t, "default-token", svc.Auth.Token)
			},
		},
		{
			name:     "auth_override_replaces_auth_only",
			override: ServiceCryptoPolicy,
			check: func(t *testing.T, svc *ServiceConfig) {
				assert.Equal(t, "default.example.com:443", svc.Endpoint)
				assert.Equal(t, "/etc/certs/ca.pem", svc.TLS.CACert)
				assert.False(t, svc.Auth.Enabled)
				assert.Equal(t, "", svc.Auth.Token)
			},
		},
		{
			name:     "full_override_replaces_all_fields",
			override: ServiceDiscovery,
			check: func(t *testing.T, svc *ServiceConfig) {
				assert.Equal(t, "discovery.example.com:443", svc.Endpoint)
				assert.True(t, svc.TLS.Insecure)
				assert.False(t, svc.Auth.Enabled)
				assert.Equal(t, "5s", svc.Timeout)
			},
		},
		{
			name:     "timeout_override_only",
			override: ServiceKeyEstablishment,
			check: func(t *testing.T, svc *ServiceConfig) {
				assert.Equal(t, "default.example.com:443", svc.Endpoint)
				assert.Equal(t, "60s", svc.Timeout)
				assert.True(t, svc.Auth.Enabled)
			},
		},
		{
			name:     "streaming_crypto_endpoint_override",
			override: ServiceStreamingCrypto,
			check: func(t *testing.T, svc *ServiceConfig) {
				assert.Equal(t, "streaming.example.com:443", svc.Endpoint)
				assert.True(t, svc.Auth.Enabled)
				assert.Equal(t, "30s", svc.Timeout)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, err := cfg.Resolve(context.Background(), tt.override)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Nil(t, svc)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, svc)
			tt.check(t, svc)
		})
	}
}

func TestResolve_PartialConfig(t *testing.T) {
	cfg, err := Load(context.Background(), "testdata/partial.yaml")
	require.NoError(t, err)

	tests := []struct {
		name     string
		override Service
		wantErr  bool
		check    func(t *testing.T, svc *ServiceConfig)
	}{
		{
			name:     "key_management_inherits_default",
			override: ServiceKeyManagement,
			check: func(t *testing.T, svc *ServiceConfig) {
				assert.Equal(t, "default.example.com:443", svc.Endpoint)
				assert.Equal(t, "/etc/certs/ca.pem", svc.TLS.CACert)
				assert.True(t, svc.Auth.Enabled)
			},
		},
		{
			name:     "crypto_overrides_endpoint",
			override: ServiceCrypto,
			check: func(t *testing.T, svc *ServiceConfig) {
				assert.Equal(t, "crypto.example.com:443", svc.Endpoint)
				assert.True(t, svc.Auth.Enabled)
				assert.Equal(t, "my-token", svc.Auth.Token)
			},
		},
		{
			name:     "bad_service_returns_error",
			override: Service(-1),
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, err := cfg.Resolve(context.Background(), tt.override)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Nil(t, svc)
				return
			}
			require.NotNil(t, svc)
			tt.check(t, svc)
		})
	}
}
