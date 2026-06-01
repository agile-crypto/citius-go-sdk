package config

import (
	"context"
	"fmt"
	"os"

	"github.ibm.com/citius/go-sdk/client/auth"
	"github.ibm.com/citius/go-sdk/client/internal/errors"
	"gopkg.in/yaml.v3"
)

type Service int

const (
	ServiceUnknown Service = iota
	ServiceKeyManagement
	ServiceCrypto
	ServiceCryptoPolicy
	ServiceDiscovery
	ServiceKeyEstablishment
	ServiceProvider
	ServiceStreamingCrypto
)

func (s Service) String() string {
	switch s {
	case ServiceKeyManagement:
		return "key_management"
	case ServiceCrypto:
		return "crypto"
	case ServiceCryptoPolicy:
		return "crypto_policy"
	case ServiceDiscovery:
		return "discovery"
	case ServiceKeyEstablishment:
		return "key_establishment"
	case ServiceProvider:
		return "provider"
	case ServiceStreamingCrypto:
		return "streaming_crypto"
	default:
		return fmt.Sprintf("unknown(%d)", s)
	}
}

func (s *Service) Parse(str string) error {
	switch str {
	case "key_management":
		*s = ServiceKeyManagement
	case "crypto":
		*s = ServiceCrypto
	case "crypto_policy":
		*s = ServiceCryptoPolicy
	case "discovery":
		*s = ServiceDiscovery
	case "key_establishment":
		*s = ServiceKeyEstablishment
	case "provider":
		*s = ServiceProvider
	case "streaming_crypto":
		*s = ServiceStreamingCrypto
	default:
		return fmt.Errorf("unknown service name %q", str)
	}
	return nil
}

// func (s Service) MarshalText() ([]byte, error) {
// 	switch s {
// 	case ServiceKeyManagement,
// 		ServiceCrypto,
// 		ServiceCryptoPolicy,
// 		ServiceDiscovery,
// 		ServiceKeyEstablishment,
// 		ServiceProvider,
// 		ServiceStreamingCrypto:
// 		return []byte(s.String()), nil
// 	default:
// 		return nil, fmt.Errorf("unknown service name %d", s)
// 	}
// }

// func (s *Service) UnmarshalText(text []byte) error {
// 	switch string(text) {
// 	case "key_management":
// 		*s = ServiceKeyManagement
// 	case "crypto":
// 		*s = ServiceCrypto
// 	case "crypto_policy":
// 		*s = ServiceCryptoPolicy
// 	case "discovery":
// 		*s = ServiceDiscovery
// 	case "key_establishment":
// 		*s = ServiceKeyEstablishment
// 	case "provider":
// 		*s = ServiceProvider
// 	case "streaming_crypto":
// 		*s = ServiceStreamingCrypto
// 	default:
// 		return fmt.Errorf("unknown service name %q", string(text))
// 	}
// 	return nil
// }

// Config holds the top-level Config configuration loaded from a YAML file.
type Config struct {
	Default   ServiceConfig                      `yaml:"default"`
	Overrides map[Service]*ServiceConfigOverride `yaml:",inline"`
}

type configYAML struct {
	Default   ServiceConfig                     `yaml:"default"`
	Overrides map[string]*ServiceConfigOverride `yaml:",inline"`
}

func (c *configYAML) toConfig(ctx context.Context) (*Config, error) {
	overrides := make(map[Service]*ServiceConfigOverride, len(c.Overrides))
	for k, v := range c.Overrides {
		var svc Service
		if err := svc.Parse(k); err != nil {
			return nil, errors.Wrap(ctx, "config.toConfig", err)
		}
		overrides[svc] = v
	}
	return &Config{
		Default:   c.Default,
		Overrides: overrides,
	}, nil
}

// ServiceConfig is a fully resolved configuration for a single service.
type ServiceConfig struct {
	Endpoint string     `yaml:"endpoint"`
	TLS      TLSConfig  `yaml:"tls"`
	Auth     AuthConfig `yaml:"auth"`
	Timeout  string     `yaml:"timeout"`
}

// ServiceConfigOverride holds per-service overrides on top of the default.
// Fields left at their zero value inherit from the default.
type ServiceConfigOverride struct {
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
func Load(ctx context.Context, path string) (*Config, error) {
	const op = "config.Load"
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	var cfgYAML configYAML
	if err := yaml.Unmarshal(data, &cfgYAML); err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}

	cfg, err := cfgYAML.toConfig(ctx)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	return cfg, nil
}

// Resolve the configuration for the given service by applying any overrides on top of the default.
// Returns an error if the service is not configured.
func (sdk *Config) Resolve(ctx context.Context, service Service) (*ServiceConfig, error) {
	const op = "config.Resolve"
	override, ok := sdk.Overrides[service]
	if !ok || override == nil {
		msg := fmt.Sprintf("service %q is not configured", service)
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument, msg)
	}
	svcCfg := sdk.Default // copy defaults

	if override.Endpoint != "" {
		svcCfg.Endpoint = override.Endpoint
	}
	if override.TLS != nil {
		svcCfg.TLS = *override.TLS
	}
	if override.Auth != nil {
		svcCfg.Auth = *override.Auth
	}
	if override.Timeout != "" {
		svcCfg.Timeout = override.Timeout
	}
	return &svcCfg, nil
}

func ResolveFromConfigFile(ctx context.Context, path string, serviceName Service) (*ServiceConfig, auth.TokenProvider, error) {
	const op = "config.ResolveFromConfigFile"
	cfg, err := Load(ctx, path)
	if err != nil {
		return nil, nil, errors.Wrap(ctx, op, err)
	}
	svcCfg, err := cfg.Resolve(ctx, serviceName)
	if err != nil {
		return nil, nil, errors.Wrap(ctx, op, err)
	}

	var tokenProvider auth.TokenProvider = nil
	if svcCfg.Auth.Enabled {
		if svcCfg.Auth.Token != "" {
			tokenProvider = auth.NewStaticToken(svcCfg.Auth.Token)
		} else {
			return nil, nil, errors.New(ctx, op, errors.CodeInvalidArgument,
				"auth is enabled but token is not provided; only static token provider are supported at this moment")
		}
	}

	return svcCfg, tokenProvider, nil
}
