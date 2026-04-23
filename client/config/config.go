package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Config holds the top-level Config configuration loaded from a YAML file.
type Config struct {
	Default          Service          `yaml:"default"`
	KeyManagement    *ServiceOverride `yaml:"key_management"`
	Crypto           *ServiceOverride `yaml:"crypto"`
	CryptoPolicy     *ServiceOverride `yaml:"crypto_policy"`
	Discovery        *ServiceOverride `yaml:"discovery"`
	KeyEstablishment *ServiceOverride `yaml:"key_establishment"`
	Provider         *ServiceOverride `yaml:"provider"`
	StreamingCrypto  *ServiceOverride `yaml:"streaming_crypto"`
}

// Service is a fully resolved configuration for a single service.
type Service struct {
	Endpoint string     `yaml:"endpoint"`
	TLS      TLSConfig  `yaml:"tls"`
	Auth     AuthConfig `yaml:"auth"`
	Timeout  string     `yaml:"timeout"`
}

// ServiceOverride holds per-service overrides on top of the default.
// Fields left at their zero value inherit from the default.
type ServiceOverride struct {
	Endpoint string      `yaml:"endpoint"`
	TLS      *TLSConfig  `yaml:"tls"`
	Auth     *AuthConfig `yaml:"auth"`
	Timeout  string      `yaml:"timeout"`
}

type TLSVersion string

const (
	TLS12 TLSVersion = "1.2"
	TLS13 TLSVersion = "1.3"
)

// TLSConfig holds TLS transport configuration.
type TLSConfig struct {
	// CACert is the path to the PEM-encoded CA certificate.
	// If empty, the system root CAs are used.
	CACert string `yaml:"ca_cert"`
	// ClientCert and ClientKey enable mutual TLS.
	ClientCert string `yaml:"client_cert"`
	ClientKey  string `yaml:"client_key"`
	// Insecure disables server certificate verification. Development only.
	Insecure   bool   `yaml:"insecure"`
	ServerName string `yaml:"server_name"`
	MinVersion string `yaml:"min_version"`
}

// AuthConfig controls whether and how requests are authenticated.
type AuthConfig struct {
	// Enabled controls whether a bearer token is attached to requests.
	Enabled bool `yaml:"enabled"`
	// Token is a static bearer token. Ignored if a TokenProvider is supplied
	// at client construction time.
	Token string `yaml:"token"`
}

// Load reads a YAML file at path and returns the parsed SDK config.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %q: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("config: parse %q: %w", path, err)
	}
	return &cfg, nil
}

// Resolve merges a per-service override onto the default configuration.
// Returns nil if the override is nil, indicating the service is not configured.
func (sdk *Config) Resolve(override *ServiceOverride) *Service {
	if override == nil {
		return nil
	}
	svc := sdk.Default // copy defaults

	if override.Endpoint != "" {
		svc.Endpoint = override.Endpoint
	}
	if override.TLS != nil {
		svc.TLS = *override.TLS
	}
	if override.Auth != nil {
		svc.Auth = *override.Auth
	}
	if override.Timeout != "" {
		svc.Timeout = override.Timeout
	}
	return &svc
}
