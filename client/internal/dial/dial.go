// Package dial provides shared gRPC connection setup for SDK service clients.
package dial

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"time"

	"github.com/agile-crypto/citius-go-sdk/client/auth"
	"github.com/agile-crypto/citius-go-sdk/client/config"
	"github.com/agile-crypto/citius-go-sdk/client/internal/errors"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

// Connect builds a grpc.ClientConn from a resolved service config.
// The auth token provider is built from the config, if auth is enabled.
func Connect(cfg *config.ServiceConfig) (*grpc.ClientConn, error) {
	if cfg == nil {
		return nil, fmt.Errorf("dial: service is not configured")
	}

	// Timeout validation only; the timeout is applied per-call by callers.
	if _, err := parseTimeout(cfg.Timeout); err != nil {
		return nil, err
	}

	var opts []grpc.DialOption

	// Transport credentials
	creds, err := buildCredentials(&cfg.TLS)
	if err != nil {
		return nil, fmt.Errorf("dial: build TLS credentials: %w", err)
	}
	opts = append(opts, grpc.WithTransportCredentials(creds))

	// Auth interceptor
	tokenProvider, err := cfg.ResolveTokenProvider()
	if err != nil {
		return nil, fmt.Errorf("dial: resolve token provider: %w", err)
	}
	if tokenProvider != nil {
		opts = append(opts, grpc.WithUnaryInterceptor(auth.UnaryInterceptor(tokenProvider)))
	}
	return grpc.NewClient(cfg.Endpoint, opts...)
}

func buildCredentials(cfg *config.TLSConfig) (credentials.TransportCredentials, error) {
	const op = "dial.buildCredentials"
	if cfg.Insecure {
		return insecure.NewCredentials(), nil
	}
	if cfg.ServerName == "" {
		return nil, errors.New(op, errors.CodeInvalidConfig, "TLS server name is required; set TLS.ServerName in config")
	}
	tlsCfg := &tls.Config{}

	switch cfg.MinVersion {
	case config.TLSVersion1_2:
		tlsCfg.MinVersion = tls.VersionTLS12
	case config.TLSVersion1_3:
		tlsCfg.MinVersion = tls.VersionTLS13
	case config.TLSVersionUnspecified:
		// Default to TLS 1.2 if not specified.
		tlsCfg.MinVersion = tls.VersionTLS12
	default:
		return nil, errors.New(op, errors.CodeInvalidConfig, "unsupported TLS version %q; must be one of %q, %q", cfg.MinVersion, config.TLSVersion1_2, config.TLSVersion1_3)
	}

	if (cfg.ClientCert == "") != (cfg.ClientKey == "") {
		return nil, errors.New(op, errors.CodeInvalidConfig, "TLS client_cert and client_key must be set together")
	}

	if cfg.CACert != "" {
		pem, err := os.ReadFile(cfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("read CA cert %q: %w", cfg.CACert, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no valid certificates found in %q", cfg.CACert)
		}
		tlsCfg.RootCAs = pool
	}

	if cfg.ClientCert != "" {
		cert, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("load client cert/key: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	if cfg.ServerName != "" {
		tlsCfg.ServerName = cfg.ServerName
	}

	return credentials.NewTLS(tlsCfg), nil
}

func parseTimeout(s string) (time.Duration, error) {
	const op = "dial.parseTimeout"
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, errors.Wrap(op, err, errors.WithCode(errors.CodeInvalidConfig))
	}
	if d < 0 {
		return 0, errors.New(op, errors.CodeInvalidConfig, "timeout %q must not be negative", s)
	}
	return d, nil
}

// Timeout returns the parsed timeout duration for a service config.
// Returns 0 if no timeout is configured or if it is invalid; [Connect] rejects invalid timeouts.
func Timeout(cfg *config.ServiceConfig) time.Duration {
	if cfg == nil {
		return 0
	}
	d, _ := parseTimeout(cfg.Timeout)
	return d
}
