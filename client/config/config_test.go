package config

import (
	"context"
	"os"
	"testing"

	"github.com/agile-crypto/citius-go-sdk/client/auth"
	"github.com/agile-crypto/citius-go-sdk/client/internal/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		wantErr  bool
		wantCode errors.Code
		check    func(t *testing.T, cfg *Config)
	}{
		{
			name: "full_config",
			path: "testdata/full.yaml",
			check: func(t *testing.T, cfg *Config) {
				assert.Equal(t, "default.example.com:443", cfg.Default.Endpoint)
				assert.Equal(t, "/etc/certs/ca.pem", cfg.Default.TLS.CACert)
				assert.Equal(t, "/etc/certs/client.pem", cfg.Default.TLS.ClientCert)
				assert.Equal(t, "/etc/certs/client.key", cfg.Default.TLS.ClientKey)
				assert.Equal(t, "default.example.com", cfg.Default.TLS.ServerName)
				assert.Equal(t, TLSVersion1_3, cfg.Default.TLS.MinVersion)
				assert.False(t, cfg.Default.TLS.Insecure)
				assert.True(t, cfg.Default.Auth.Enabled)
				assert.Equal(t, "default-token", cfg.Default.Auth.StaticToken)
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
		{
			name:     "invalid_service",
			path:     "testdata/invalid_service_name.yaml",
			wantErr:  true,
			wantCode: errors.CodeInvalidConfig,
		},
		{
			name:     "invalid_value_type",
			path:     "testdata/invalid_value_type.yaml",
			wantErr:  true,
			wantCode: errors.CodeInvalidConfig,
		},
		{
			name:     "malformed_yaml",
			path:     "testdata/malformed.yaml",
			wantErr:  true,
			wantCode: errors.CodeInvalidConfig,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Load(context.Background(), tt.path)
			if tt.wantErr {
				require.Error(t, err)
				if tt.wantCode != errors.CodeInternal {
					var e *errors.Error
					require.True(t, errors.As(err, &e))
					assert.Equal(t, tt.wantCode, e.Code)
				}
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
				assert.Equal(t, "default-token", svc.Auth.StaticToken)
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
				assert.Equal(t, "default-token", svc.Auth.StaticToken)
			},
		},
		{
			name:     "auth_override_replaces_auth_only",
			override: ServiceCryptoPolicy,
			check: func(t *testing.T, svc *ServiceConfig) {
				assert.Equal(t, "default.example.com:443", svc.Endpoint)
				assert.Equal(t, "/etc/certs/ca.pem", svc.TLS.CACert)
				assert.False(t, svc.Auth.Enabled)
				assert.Equal(t, "", svc.Auth.StaticToken)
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
			// Also resolve from file
			svc0, err0 := ResolveConfigFromFile(context.Background(), "testdata/full.yaml", tt.override)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Nil(t, svc)
				assert.Error(t, err0)
				assert.Nil(t, svc0)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, svc)
			tt.check(t, svc)
			require.NoError(t, err0)
			require.NotNil(t, svc0)
			tt.check(t, svc0)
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
				assert.Equal(t, "my-token", svc.Auth.StaticToken)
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

func TestResolveTokenProvider_WithTokenSource(t *testing.T) {

	tests := []struct {
		name               string
		cfgPath            string
		services           []Service
		wantErrForAuth     bool
		check              func(t *testing.T, svc *ServiceConfig)
		checkTokenProvider func(t *testing.T, tokenProvider auth.TokenProvider)
	}{
		{
			name:     "load token source",
			cfgPath:  "testdata/token_source.yaml",
			services: []Service{ServiceKeyManagement, ServiceCrypto},
			check: func(t *testing.T, svc *ServiceConfig) {
				assert.Equal(t, "default.example.com:443", svc.Endpoint)
				assert.Equal(t, "/etc/certs/ca.pem", svc.TLS.CACert)
				assert.True(t, svc.Auth.Enabled)
				assert.Equal(t, svc.Auth.StaticToken, "")
				assert.Equal(t, svc.Auth.TokenSource, "testdata/example.token")
				tokenBytes, err := os.ReadFile("testdata/example.token")
				require.NoError(t, err)
				assert.Equal(t, string(tokenBytes), "example-token")
			},
			checkTokenProvider: func(t *testing.T, tokenProvider auth.TokenProvider) {
				require.NotNil(t, tokenProvider)
				expectedTokenProvider, err := auth.NewTokenSource("testdata/example.token")
				require.NoError(t, err)
				assert.Equal(t, expectedTokenProvider, tokenProvider)
			},
		},
		{
			name:           "static token and token source fails",
			cfgPath:        "testdata/multiple_token.yaml",
			services:       []Service{ServiceKeyManagement, ServiceCrypto},
			wantErrForAuth: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Load(context.Background(), tt.cfgPath)
			require.NoError(t, err)
			for _, svc := range tt.services {
				svcCfg, err := cfg.Resolve(context.Background(), svc)
				require.NotNil(t, svcCfg)
				require.NoError(t, err)
				tokenProvider, err := svcCfg.ResolveTokenProvider()
				if tt.wantErrForAuth {
					require.Error(t, err)
					assert.Nil(t, tokenProvider)
					return
				}
				tt.check(t, svcCfg)
				tt.checkTokenProvider(t, tokenProvider)
			}
		})
	}
}

func TestResolveTokenProvider_AuthEnabled(t *testing.T) {
	tc := []struct {
		name          string
		tokenSource   string
		staticToken   string
		expectedToken string
		wantErr       bool
	}{
		{
			name:    "missing_token",
			wantErr: true,
		},
		{
			name:        "invalid_token_source",
			tokenSource: "invalid_path.token",
			wantErr:     true,
		},
	}
	for _, tt := range tc {
		t.Run(tt.name, func(t *testing.T) {
			cfg := ServiceConfig{
				Endpoint: "localhost:5000",
				TLS: TLSConfig{
					Insecure: true,
				},
				Auth: AuthConfig{
					Enabled:     true,
					TokenSource: tt.tokenSource,
				},
			}
			tokenProvider, err := cfg.ResolveTokenProvider()
			if tt.wantErr {
				require.Error(t, err)
				require.Nil(t, tokenProvider)
			} else {
				ctx := context.Background()
				require.NoError(t, err)
				tok, err := tokenProvider.Token(ctx)
				require.NoError(t, err)
				require.Equal(t, tt.expectedToken, tok)
			}
		})
	}
}

func TestService_String(t *testing.T) {
	for svc := range serviceMax {
		if svc == ServiceUnknown {
			require.Equal(t, ServiceUnknownString, svc.String())
		} else {
			s, ok := servicesName[svc]
			require.True(t, ok)
			require.Equal(t, s, svc.String())
		}
	}
}

func TestService_Parse_UnknownServiceReturnsError(t *testing.T) {
	var svc Service
	err := svc.Parse("unknown_service")
	require.Error(t, err)
}

func TestService_StringAndParseAreConsistent(t *testing.T) {
	for svc := range serviceMax {
		if svc != ServiceUnknown {
			s := svc.String()
			var parsedSvc Service
			err := parsedSvc.Parse(s)
			require.NoError(t, err)
			require.Equal(t, svc, parsedSvc)
		}
	}
}
