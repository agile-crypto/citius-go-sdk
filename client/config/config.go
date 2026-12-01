package config

import (
	"context"
	"fmt"
	"os"

	"github.com/agile-crypto/citius-go-sdk/client/auth"
	"github.com/agile-crypto/citius-go-sdk/client/internal/errors"
	"gopkg.in/yaml.v3"
)

// Service represents a service name in the SDK configuration.
// It is used to identify which service's configuration to resolve from the SDK config file.
type Service int

// ServiceUnknownString is the string representation of an unknown service.
const ServiceUnknownString string = "unknown"

const (
	ServiceUnknown Service = iota
	ServiceKeyManagement
	ServiceCrypto
	ServiceCryptoPolicy
	ServiceDiscovery
	ServiceKeyEstablishment
	ServiceProvider
	ServiceStreamingCrypto

	serviceMax
)

var servicesName map[Service]string = map[Service]string{
	ServiceKeyManagement:    "key_management",
	ServiceCrypto:           "crypto",
	ServiceCryptoPolicy:     "crypto_policy",
	ServiceDiscovery:        "discovery",
	ServiceKeyEstablishment: "key_establishment",
	ServiceProvider:         "provider",
	ServiceStreamingCrypto:  "streaming_crypto",
}

// Holds mapping string -> Service
var servicesValue map[string]Service = func() map[string]Service {
	res := make(map[string]Service, len(servicesName))
	for s, name := range servicesName {
		res[name] = s
	}
	return res
}()

// String returns the string representation of the Service.
func (s Service) String() string {
	str, ok := servicesName[s]
	if !ok {
		return ServiceUnknownString
	}
	return str
}

// Parse sets the Service value based on the provided string representation.
// Returns an error if the string does not correspond to a known service.
func (s *Service) Parse(str string) error {
	svc, ok := servicesValue[str]
	if !ok {
		return fmt.Errorf("unknown service name %q", str)
	}
	*s = svc
	return nil
}

// Config holds the top-level configuration loaded from a YAML file.
type Config struct {
	Default   ServiceConfig
	Overrides map[Service]*ServiceConfigOverride
}

// configYAML is an intermediate struct used for unmarshaling the YAML configuration file, that
// is then converted to the final [Config] struct.
type configYAML struct {
	Default   ServiceConfig                     `yaml:"default"`
	Overrides map[string]*ServiceConfigOverride `yaml:",inline"`
}

// toConfig converts the intermediate [configYAML] struct to the final [Config] struct, resolving service names to [Service] values.
func (c *configYAML) toConfig() (*Config, error) {
	overrides := make(map[Service]*ServiceConfigOverride, len(c.Overrides))
	for k, v := range c.Overrides {
		var svc Service
		if err := svc.Parse(k); err != nil {
			return nil, errors.Wrap("config.toConfig", err)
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

// TLSVersion represents the version of TLS to use for secure connections.
type TLSVersion string

const (
	// Unspecified means the default TLS version will be used
	TLSVersionUnspecified TLSVersion = ""
	// TLS 1.2
	TLSVersion1_2 TLSVersion = "1.2"
	// TLS 1.3
	TLSVersion1_3 TLSVersion = "1.3"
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
	Insecure   bool       `yaml:"insecure"`
	ServerName string     `yaml:"server_name"`
	MinVersion TLSVersion `yaml:"min_version"`
}

// AuthConfig controls whether and how requests are authenticated.
type AuthConfig struct {
	// Enabled controls whether a bearer token is attached to requests.
	Enabled bool `yaml:"enabled"`
	// StaticToken is a static bearer token. Ignored if a TokenProvider is supplied
	// at client construction time.
	StaticToken string `yaml:"static_token"`
	// TokenSource is a path to a file containing a bearer token. Ignored if a TokenProvider is supplied
	// at client construction time.
	TokenSource string `yaml:"token_source"`
}

// Load reads a YAML file at path and returns the parsed SDK config.
func Load(ctx context.Context, path string) (*Config, error) {
	const op = "config.Load"
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Wrap(op, err)
	}
	var cfgYAML configYAML

	// Note: YAML 1.1 booleans (yes/no/on/off) are accepted by yaml.v3.
	if err := yaml.Unmarshal(data, &cfgYAML); err != nil {
		return nil, errors.Wrap(op, err, errors.WithCode(errors.CodeInvalidConfig))
	}

	cfg, err := cfgYAML.toConfig()
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithCode(errors.CodeInvalidConfig))
	}
	return cfg, nil
}

// Resolve the configuration for the given service by applying any overrides on top of the default.
// Returns an error if the service is not configured.
func (sdk *Config) Resolve(ctx context.Context, service Service) (*ServiceConfig, error) {
	const op = "config.Resolve"
	override, ok := sdk.Overrides[service]
	if !ok || override == nil {
		return nil, errors.New(op, errors.CodeInvalidArgument, "service %q is not configured", service)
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

// ResolveTokenProvider returns the instance of [auth.TokenProvider] described by the configuration.
func (cfg *ServiceConfig) ResolveTokenProvider() (auth.TokenProvider, error) {
	const op = "config.(ServiceConfig).ResolveTokenProvider"
	var tokenProvider auth.TokenProvider = nil
	if cfg.Auth.Enabled {
		optCount := 0
		if cfg.Auth.StaticToken != "" {
			optCount++
			tokenProvider = auth.NewStaticToken(cfg.Auth.StaticToken)
		}
		if cfg.Auth.TokenSource != "" {
			optCount++
			var err error
			tokenProvider, err = auth.NewTokenSource(cfg.Auth.TokenSource)
			if err != nil {
				return nil, errors.Wrap(op, err)
			}
		}
		if optCount == 0 {
			return nil, errors.New(op, errors.CodeInvalidArgument,
				"auth is enabled but token is not provided; only static and source token provider are supported at this moment")
		} else if optCount > 1 {
			return nil, errors.New(op, errors.CodeInvalidArgument,
				"auth is enabled but multiple token providers are configured; only one of static or source token provider can be used")
		}
	}
	return tokenProvider, nil
}

// ResolveFromConfigFile reads a YAML config file at path and resolves the configuration for the given service.
// Returns an error if the service is not configured or if the config file cannot be read or parsed.
func ResolveConfigFromFile(ctx context.Context, path string, serviceName Service) (*ServiceConfig, error) {
	const op = "config.ResolveConfigFromFile"
	cfg, err := Load(ctx, path)
	if err != nil {
		return nil, errors.Wrap(op, err)
	}
	svcCfg, err := cfg.Resolve(ctx, serviceName)
	if err != nil {
		return nil, errors.Wrap(op, err)
	}
	return svcCfg, nil
}
