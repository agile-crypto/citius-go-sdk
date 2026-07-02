package main

import (
	"context"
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

func init() {
	cfg, err := buildConfigFromEnv(RoleAdmin)
	if err != nil {
		log.Fatalf("failed to build config: %v", err)
	}
	fmt.Printf("config: %v", cfg)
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

const defaultTimeout = "30s"

func buildConfigFromEnv(role Role) (*config.ServiceConfig, error) {
	serverAddr := os.Getenv("CITIUS_ADDR")
	if serverAddr == "" {
		return nil, fmt.Errorf("CITIUS_ADDR environment variable is not set")
	}
	slog.Info("CITIUS_ADDR", "addr", serverAddr)
	caCertFile := os.Getenv("CITIUS_TLS_CA")
	if caCertFile == "" {
		return nil, fmt.Errorf("CITIUS_TLS_CA environment variable is not set")
	}
	var roleStr string
	switch role {
	case RoleAdmin:
		roleStr = "ADMIN"
	case RoleNoPermission:
		roleStr = "NOPERM"
	case RoleReadOnly:
		roleStr = "READONLY"
	case RoleTester:
		roleStr = "TESTER"
	}
	tokenFile := os.Getenv(fmt.Sprintf("SVC_%s_TOKEN_FILE", roleStr))
	var auth config.AuthConfig
	if tokenFile == "" {
		auth = config.AuthConfig{
			Enabled: false,
		}
	} else {
		auth = config.AuthConfig{
			Enabled:     true,
			TokenSource: tokenFile,
		}
	}
	_ = auth
	serverName := os.Getenv("CITIUS_TLS_SERVER_NAME")
	if serverName == "" {
		// Strip the port from CITIUS_ADDR. host:port → host.
		// IPv6 literals are wrapped in brackets and fall through to
		// SplitHostPort cleanly.
		if h, _, splitErr := net.SplitHostPort(serverAddr); splitErr == nil && h != "" {
			serverName = h
		} else {
			serverName = serverAddr
		}
	}
	res := &config.ServiceConfig{
		Endpoint: serverAddr,
		TLS: config.TLSConfig{
			Insecure: true,
			// ServerName: serverName,
			// MinVersion: string(config.TLS12),
			// CACert:     caCertFile,
		},
		// Auth:    auth,
		Auth:    config.AuthConfig{Enabled: false},
		Timeout: defaultTimeout,
	}
	return res, nil
}

func main() {
	// Example API calls
	var err error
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
	slog.Info("Creating a policy: ", ok)
	// 1. Create key
	createReq := keymanagement.NewCreateKeyRequest("test-key-name", "example-policy", scope.SignatureStandard)
	_, err = kmClient.CreateKey(ctx, createReq)
	if err != nil {
		log.Fatalf("failed to create key: %v", err)
	}

	// 2. Encryption
	encryptReq := crypto.NewEncryptRequest("test-key-name", []byte("example plaintext")).
		WithAeadParams([]byte("test-aad"))
	_, err = cryptoClient.Encrypt(ctx, encryptReq)
	if err != nil {
		log.Fatalf("failed to encrypt: %v", err)
	}

	// 3. Decryption
	decryptReq := crypto.NewDecryptRequest("test-key-name", []byte("example ciphertext"), &crypto.Metadata{}).
		WithAeadParams([]byte("test-aad"))
	_, err = cryptoClient.Decrypt(ctx, decryptReq)
	if err != nil {
		log.Fatalf("failed to decrypt: %v", err)
	}

	// 4. Transform key
	transformReq := keymanagement.NewTransformKeyRequest("test-key-name", scope.AeadStandard)
	_, err = kmClient.TransformKey(ctx, transformReq)
	if err != nil {
		log.Fatalf("failed to transform key: %v", err)
	}
}
