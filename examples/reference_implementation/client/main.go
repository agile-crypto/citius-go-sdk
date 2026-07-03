package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"os"

	"github.ibm.com/citius/go-sdk/client/common/scope"
	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/client/crypto"
	"github.ibm.com/citius/go-sdk/client/cryptopolicy"
	"github.ibm.com/citius/go-sdk/client/keymanagement"
)

var (
	cryptoClient *crypto.Client
	kmClient     *keymanagement.Client
	policyClient *cryptopolicy.Client
)

var ctx context.Context = context.Background()

func initServices(cfg *config.ServiceConfig) {
	tokenProvider, err := cfg.ResolveTokenProvider()
	if err != nil {
		log.Fatalf("failed to resolve token provider: %v", err)
	}
	cryptoClient, err = crypto.NewClientFromConfig(ctx, cfg, tokenProvider)
	if err != nil {
		log.Fatalf("failed to create crypto client: %v", err)
	}
	kmClient, err = keymanagement.NewClientFromConfig(ctx, cfg, tokenProvider)
	if err != nil {
		log.Fatalf("failed to create key management client: %v", err)
	}
	policyClient, err = cryptopolicy.NewClientFromConfig(ctx, cfg, tokenProvider)
	if err != nil {
		log.Fatalf("failed to create crypto policy client: %v", err)
	}
}

type Role int

const (
	RoleUnknown Role = iota
	RoleAdmin
	RoleNoPermission
	RoleReadOnly
	RoleTester
)

var roleStrings = map[Role]string{
	RoleUnknown:      "UNKNOWN",
	RoleAdmin:        "ADMIN",
	RoleNoPermission: "NOPERM",
	RoleReadOnly:     "READONLY",
	RoleTester:       "TESTER",
}

func (r Role) String() string {
	s, ok := roleStrings[r]
	if !ok {
		return "UNKNOWN"
	}
	return s
}

const defaultTimeout = "30s"

// resolveTLSServerName returns the TLS server name to use for TLS setup.
// If tlsServerName is provided, it is used. Otherwise, the host part of serverAddr is used.
func resolveTLSServerName(tlsServerName string, serverAddr string) string {
	if tlsServerName != "" {
		return tlsServerName
	}
	// Strip the port from CITIUS_ADDR. host:port → host.
	// IPv6 literals are wrapped in brackets and fall through to
	// SplitHostPort cleanly.
	if h, _, splitErr := net.SplitHostPort(serverAddr); splitErr == nil && h != "" {
		return h
	}
	return serverAddr
}

func buildTLSConfig(tlsServerName string, tlsCACertFile string) *config.TLSConfig {
	return &config.TLSConfig{
		Insecure:   false,
		ServerName: tlsServerName,
		MinVersion: string(config.TLS12),
		CACert:     tlsCACertFile,
	}
}

func buildAuthConfig(authTokenFile string) *config.AuthConfig {
	return &config.AuthConfig{
		Enabled:     true,
		TokenSource: authTokenFile,
	}
}

func main() {
	withTLS := flag.Bool("tls", false, "Use TLS when connecting to the server (default: false)")
	tlsCACertfile := flag.String("tls-ca", os.Getenv("CITIUS_TLS_CA"), "Path to the CA certificate file for TLS (default: $CITIUS_TLS_CA)")
	withAuth := flag.Bool("auth", false, "Use authentication when connecting to the server (default: false)")
	serverAddr := flag.String("addr", os.Getenv("CITIUS_ADDR"), "Address of the Citius server (default: $CITIUS_ADDR)")
	role := flag.String("role", RoleAdmin.String(), "Role to use for authentication (ADMIN, NOPERM, READONLY, TESTER), default to ADMIN")
	defaultTokenEnv := fmt.Sprintf("SVC_%s_TOKEN_FILE", *role)
	authTokenFile := flag.String("auth-token-file", os.Getenv(defaultTokenEnv), "Path to the authentication token file (default: $"+defaultTokenEnv+")")
	serverName := flag.String("tls-server-name", os.Getenv("CITIUS_TLS_SERVER_NAME"), "Server name for TLS verification (default: $CITIUS_TLS_SERVER_NAME)")
	flag.Parse()

	if serverAddr == nil || *serverAddr == "" {
		log.Fatalf("Server address is not provided. Please set the --addr flag or the CITIUS_ADDR environment variable.")
	}
	cfg := &config.ServiceConfig{
		Endpoint: *serverAddr,
		Timeout:  defaultTimeout,
		TLS: config.TLSConfig{
			Insecure: true,
		},
		Auth: config.AuthConfig{
			Enabled: false,
		},
	}
	if withTLS != nil && *withTLS {
		if tlsCACertfile == nil || *tlsCACertfile == "" {
			log.Fatalf("TLS is enabled but no CA certificate file is provided. Please set the --tls-ca flag or the CITIUS_TLS_CA environment variable.")
		}
		serverName := resolveTLSServerName(*serverName, *serverAddr)
		tlsConfig := buildTLSConfig(serverName, *tlsCACertfile)
		cfg.TLS = *tlsConfig
		slog.Info("TLS configuration", "server_name", tlsConfig.ServerName, "ca_cert", tlsConfig.CACert)
	}
	if withAuth != nil && *withAuth {
		if authTokenFile == nil || *authTokenFile == "" {
			log.Fatalf("Authentication is enabled but no token file is provided. Please set the --auth-token-file flag or the %s environment variable.", defaultTokenEnv)
		}
		authConfig := buildAuthConfig(*authTokenFile)
		cfg.Auth = *authConfig
		slog.Info("Authentication configuration", "token_source", authConfig.TokenSource)
	}

	// Initialize services with config
	initServices(cfg)

	// Example API calls
	// 1. Create policy
	policyDoc := `{
		"version": "1",
		"allowed_templates": ["ecdsa-p256-sha256-der"],
		"allowed_operations": {
			"key_operations": ["create_key", "read_key", "sign", "verify"]
		}
	}`
	ok, msg, err := policyClient.CreatePolicy(ctx, "example-policy", policyDoc)
	if err != nil {
		log.Fatalf("failed to create policy: %v", err)
	}
	if !ok {
		log.Fatalf("failed to create policy: %s", msg)
	}
	slog.Info("Policy creation complete", slog.Bool("policy_created", ok))
	// 1. Create key
	createReq := keymanagement.NewCreateKeyRequest("test-key-name", "example-policy", scope.SignatureStandard)
	createResp, err := kmClient.CreateKey(ctx, createReq)
	if err != nil {
		log.Fatalf("failed to create key: %v", err)
	}
	if createResp == nil {
		log.Fatalf("failed to create key: nil response")
	}
	slog.Info("Create key", slog.Any("success", createResp.Success))

	// 2. Signature
	signReq := crypto.NewSignRequest("test-key-name", []byte("example plaintext"))
	signResp, err := cryptoClient.Sign(ctx, signReq)
	if err != nil {
		log.Fatalf("failed to sign: %v", err)
	}
	if signResp == nil {
		log.Fatalf("failed to sign: nil response")
	}
	slog.Info("Signature complete", slog.Int("signature size", len(signResp.Signature())))

	// 3. Verification
	verifyReq := crypto.NewVerifyRequest("test-key-name", []byte("example plaintext"), signResp.Signature(), signResp.Metadata())
	verifyResp, err := cryptoClient.Verify(ctx, verifyReq)
	if err != nil {
		log.Fatalf("verification failed: %v", err)
	}
	slog.Info("Verification complete", slog.Bool("valid", verifyResp.Valid()))

	// // 4. Transform key
	// transformReq := keymanagement.NewTransformKeyRequest("test-key-name", scope.AeadStandard)
	// _, err = kmClient.TransformKey(ctx, transformReq)
	// if err != nil {
	// 	log.Fatalf("failed to transform key: %v", err)
	// }
}
