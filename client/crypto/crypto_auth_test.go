package crypto

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.ibm.com/citius/go-sdk/client/auth"
	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/client/internal/dial"
	"github.ibm.com/citius/go-sdk/gen/go/api/messages"
	"github.ibm.com/citius/go-sdk/gen/go/api/services"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// ── Auth-checking mock CryptoService server ───────────────────────────────────

type authCheckServer struct {
	services.UnsafeCryptoServiceServer
	expectedToken string
}

var _ services.CryptoServiceServer = (*authCheckServer)(nil)

func (s *authCheckServer) checkAuth(ctx context.Context) error {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "no metadata")
	}
	vals := md.Get("authorization")
	if len(vals) == 0 || vals[0] != "Bearer "+s.expectedToken {
		return status.Error(codes.Unauthenticated, "invalid token")
	}
	return nil
}

func (s *authCheckServer) Encrypt(ctx context.Context, _ *messages.EncryptRequest) (*messages.EncryptResponse, error) {
	if err := s.checkAuth(ctx); err != nil {
		return nil, err
	}
	return &messages.EncryptResponse{}, nil
}

func (s *authCheckServer) Decrypt(ctx context.Context, _ *messages.DecryptRequest) (*messages.DecryptResponse, error) {
	return nil, s.checkAuth(ctx)
}

func (s *authCheckServer) Sign(ctx context.Context, _ *messages.SignRequest) (*messages.SignResponse, error) {
	return nil, s.checkAuth(ctx)
}

func (s *authCheckServer) Verify(ctx context.Context, _ *messages.VerifyRequest) (*messages.VerifyResponse, error) {
	return nil, s.checkAuth(ctx)
}

func (s *authCheckServer) DigestSign(ctx context.Context, _ *messages.DigestSignRequest) (*messages.DigestSignResponse, error) {
	return nil, s.checkAuth(ctx)
}

func (s *authCheckServer) DigestVerify(ctx context.Context, _ *messages.DigestVerifyRequest) (*messages.DigestVerifyResponse, error) {
	return nil, s.checkAuth(ctx)
}

func (s *authCheckServer) GenerateMAC(ctx context.Context, _ *messages.GenerateMACRequest) (*messages.GenerateMACResponse, error) {
	return nil, s.checkAuth(ctx)
}

func (s *authCheckServer) VerifyMAC(ctx context.Context, _ *messages.VerifyMACRequest) (*messages.VerifyMACResponse, error) {
	return nil, s.checkAuth(ctx)
}

func (s *authCheckServer) Digest(ctx context.Context, _ *messages.DigestRequest) (*messages.DigestResponse, error) {
	return nil, s.checkAuth(ctx)
}

func (s *authCheckServer) Xof(ctx context.Context, _ *messages.XofRequest) (*messages.XofResponse, error) {
	return nil, s.checkAuth(ctx)
}

func (s *authCheckServer) GenerateRandom(ctx context.Context, _ *messages.GenerateRandomRequest) (*messages.GenerateRandomResponse, error) {
	return nil, s.checkAuth(ctx)
}

func (s *authCheckServer) SeedRandom(ctx context.Context, _ *messages.SeedRandomRequest) (*messages.SeedRandomResponse, error) {
	return nil, s.checkAuth(ctx)
}

// startInsecureServer starts a gRPC server with the given CryptoServiceServer and returns its address.
func startInsecureServer(t *testing.T, srv services.CryptoServiceServer) string {
	t.Helper()
	gs := grpc.NewServer()
	services.RegisterCryptoServiceServer(gs, srv)
	lis, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)
	ch := make(chan error, 1)
	go func() {
		ch <- gs.Serve(lis)
	}()
	select {
	case err := <-ch:
		require.NoError(t, err, "server failed to start")
	default:
	}
	t.Cleanup(gs.Stop)
	return lis.Addr().String()
}

// startTLSServer starts a gRPC server with TLS and returns its address.
func startTLSServer(t *testing.T, srv services.CryptoServiceServer, certFile, keyFile string) string {
	t.Helper()
	creds, err := credentials.NewServerTLSFromFile(certFile, keyFile)
	require.NoError(t, err)
	gs := grpc.NewServer(grpc.Creds(creds))
	services.RegisterCryptoServiceServer(gs, srv)
	lis, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)
	ch := make(chan error, 1)
	go func() {
		ch <- gs.Serve(lis)
	}()
	select {
	case err := <-ch:
		require.NoError(t, err, "server failed to start")
	default:
	}
	t.Cleanup(gs.Stop)
	return lis.Addr().String()
}

func startmTLSServer(t *testing.T, srv services.CryptoServiceServer, certFile, keyFile, clientCaCertFile string) string {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	require.NoError(t, err)

	caCert, err := os.ReadFile(clientCaCertFile)
	require.NoError(t, err)
	caPool := x509.NewCertPool()
	require.True(t, caPool.AppendCertsFromPEM(caCert))

	creds := credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	gs := grpc.NewServer(grpc.Creds(creds))
	services.RegisterCryptoServiceServer(gs, srv)
	addr := "localhost:50051"
	lis, err := net.Listen("tcp", addr)
	require.NoError(t, err)
	ch := make(chan error, 1)
	go func() {
		ch <- gs.Serve(lis)
	}()
	select {
	case err := <-ch:
		require.NoError(t, err, "server failed to start")
	default:
	}
	t.Cleanup(gs.Stop)
	return addr
}

// encryptRequest is a minimal valid Encrypt request for triggering an RPC.
func encryptRequest() *messages.EncryptRequest {
	return &messages.EncryptRequest{
		KeyName:     "k",
		Plaintext:   []byte("data"),
		ScopeParams: &messages.EncryptRequest_NoParams{},
	}
}

// ── Token injection tests ─────────────────────────────────────────────────────

func TestTokenInjection(t *testing.T) {
	tests := []struct {
		name          string
		expectedToken string // token the server expects
		buildCfg      func(addr string) *config.ServiceConfig
		provider      auth.TokenProvider
		wantAuthErr   bool // true = expect Unauthenticated from server
	}{
		{
			name:          "with_static_token",
			expectedToken: "token_with_static_token",
			buildCfg: func(addr string) *config.ServiceConfig {
				return &config.ServiceConfig{
					Endpoint: addr,
					TLS:      config.TLSConfig{Insecure: true},
					Auth:     config.AuthConfig{Enabled: false},
				}
			},
			provider: auth.NewStaticToken("token_with_static_token"),
		},
		{
			name:          "with_config_token",
			expectedToken: "token_with_config_token",
			buildCfg: func(addr string) *config.ServiceConfig {
				return &config.ServiceConfig{
					Endpoint: addr,
					TLS:      config.TLSConfig{Insecure: true},
					Auth:     config.AuthConfig{Enabled: true, StaticToken: "token_with_config_token"},
				}
			},
			provider: nil, // use config token
		},
		{
			name:          "wrong_token",
			expectedToken: "token_wrong_token",
			buildCfg: func(addr string) *config.ServiceConfig {
				return &config.ServiceConfig{
					Endpoint: addr,
					TLS:      config.TLSConfig{Insecure: true},
					Auth:     config.AuthConfig{Enabled: false},
				}
			},
			provider:    auth.NewStaticToken("wrong-value"),
			wantAuthErr: true,
		},
		{
			name:          "auth_disabled",
			expectedToken: "token_auth_disabled",
			buildCfg: func(addr string) *config.ServiceConfig {
				return &config.ServiceConfig{
					Endpoint: addr,
					TLS:      config.TLSConfig{Insecure: true},
					Auth:     config.AuthConfig{Enabled: false},
				}
			},
			provider:    nil, // no token sent
			wantAuthErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &authCheckServer{expectedToken: tt.expectedToken}
			addr := startInsecureServer(t, mock)

			cfg := tt.buildCfg(addr)
			conn, err := dial.Connect(cfg, tt.provider)
			require.NoError(t, err)
			t.Cleanup(func() { conn.Close() })

			client := services.NewCryptoServiceClient(conn)
			_, err = client.Encrypt(context.Background(), encryptRequest())

			if tt.wantAuthErr {
				require.Error(t, err)
				assert.Equal(t, codes.Unauthenticated, status.Code(err))
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// ── TLS tests ─────────────────────────────────────────────────────────────────

func TestTLS(t *testing.T) {
	const certFile = "testdata/server_cert.pem"
	const keyFile = "testdata/server_key.pem"
	const caCertFile = "testdata/ca_cert.pem"

	// A passthrough server that always returns success (auth not checked here).
	passthroughSrv := &authCheckServer{expectedToken: ""}
	tests := []struct {
		name     string
		buildCfg func(addr string) *config.ServiceConfig
		wantErr  bool
	}{
		{
			name: "tls_insecure",
			buildCfg: func(addr string) *config.ServiceConfig {
				return &config.ServiceConfig{
					Endpoint: addr,
					TLS:      config.TLSConfig{Insecure: true},
				}
			},
		},
		{
			name: "tls_valid_ca",
			buildCfg: func(addr string) *config.ServiceConfig {
				return &config.ServiceConfig{
					Endpoint: addr,
					TLS:      config.TLSConfig{CACert: caCertFile, ServerName: "crypto.test.example.com"},
				}
			},
		},
		{
			name: "tls_missing_ca",
			buildCfg: func(addr string) *config.ServiceConfig {
				return &config.ServiceConfig{
					Endpoint: addr,
					TLS:      config.TLSConfig{Insecure: false}, // no CA → uses system roots
				}
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var addr string
			if tt.name == "tls_insecure" {
				// TLS server — insecure client can still connect when server has TLS
				// because insecure.NewCredentials() bypasses TLS entirely.
				// Use a plain (non-TLS) server for the insecure case to keep it simple.
				addr = startInsecureServer(t, passthroughSrv)
			} else {
				addr = startTLSServer(t, passthroughSrv, certFile, keyFile)
			}

			cfg := tt.buildCfg(addr)
			conn, err := dial.Connect(cfg, nil)
			require.NoError(t, err)
			t.Cleanup(func() { conn.Close() })

			client := services.NewCryptoServiceClient(conn)
			// For the wrong-token server, pass expected="" so checkAuth will fail.
			// But we only care about TLS errors here, so override with a fresh server
			// that doesn't do auth.
			_, callErr := client.Encrypt(context.Background(), encryptRequest())

			if tt.wantErr {
				require.Error(t, callErr)
			} else {
				// Auth error from passthroughSrv (expected="" → token mismatch) is fine;
				// we only care that the TLS handshake succeeded (no transport error).
				if callErr != nil {
					assert.Equal(t, codes.Unauthenticated, status.Code(callErr),
						"expected at most an auth error, not a transport error")
				}
			}
		})
	}
}

// TestTLS_ValidCA_ConnectsSuccessfully verifies end-to-end TLS with a correctly
// configured CA cert and a server that accepts any call.
func TestTLS_ValidCA_ConnectsSuccessfully(t *testing.T) {
	const certFile = "testdata/server_cert.pem"
	const keyFile = "testdata/server_key.pem"
	const caCertFile = "testdata/ca_cert.pem"

	// Server that accepts any token (including empty).
	srv := &authCheckServer{expectedToken: ""}

	// Load the cert PEM to build a custom CA pool matching the self-signed cert.
	caCert, err := os.ReadFile(caCertFile)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(caCert))

	addr := startTLSServer(t, srv, certFile, keyFile)

	// Connect using the self-signed cert as trusted CA.
	tlsCreds := credentials.NewTLS(&tls.Config{
		RootCAs:    pool,
		ServerName: "crypto.test.example.com",
		MinVersion: tls.VersionTLS12,
	})
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(tlsCreds))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	// Any RPC error here is an auth error (not TLS), which means TLS worked.
	client := services.NewCryptoServiceClient(conn)
	_, callErr := client.Encrypt(context.Background(), encryptRequest())
	if callErr != nil {
		assert.Equal(t, codes.Unauthenticated, status.Code(callErr))
	}
}

// TestStaticToken verifies the StaticToken implementation.
func TestStaticToken(t *testing.T) {
	tests := []struct {
		name  string
		token string
	}{
		{name: "non_empty", token: "abc123"},
		{name: "empty", token: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := auth.NewStaticToken(tt.token)
			got, err := p.Token(context.Background())
			require.NoError(t, err)
			assert.Equal(t, tt.token, got)
		})
	}
}

// TestUnaryInterceptor_AttachesToken verifies the interceptor attaches a token.
func TestUnaryInterceptor_AttachesToken(t *testing.T) {
	tests := []struct {
		name  string
		token string
	}{
		{name: "bearer_token", token: "my-secret"},
		{name: "empty_token_no_header", token: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &authCheckServer{expectedToken: tt.token}
			addr := startInsecureServer(t, mock)

			conn, err := grpc.NewClient(addr,
				grpc.WithTransportCredentials(insecure.NewCredentials()),
				grpc.WithUnaryInterceptor(auth.UnaryInterceptor(auth.NewStaticToken(tt.token))),
			)
			require.NoError(t, err)
			t.Cleanup(func() { conn.Close() })

			client := services.NewCryptoServiceClient(conn)
			_, err = client.Encrypt(context.Background(), encryptRequest())
			if tt.token == "" {
				// Empty token → no header → server returns Unauthenticated
				require.Error(t, err)
				assert.Equal(t, codes.Unauthenticated, status.Code(err))
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestMutualTLS(t *testing.T) {
	const clientCertFile = "testdata/client_cert.pem"
	const clientKeyFile = "testdata/client_key.pem"
	const serverCertFile = "testdata/server_cert.pem"
	const serverKeyFile = "testdata/server_key.pem"

	const clientCaCertFile = "testdata/client_ca_cert.pem"
	const caCertFile = "testdata/ca_cert.pem"
	const caKeyFile = "testdata/ca_key.pem"
	const token = "mTLS_token"

	server := &authCheckServer{expectedToken: token}

	tests := []struct {
		name      string
		clientCfg func(addr string) *config.ServiceConfig
		wantErr   bool
	}{
		{
			name: "tls_insecure",
			clientCfg: func(addr string) *config.ServiceConfig {
				return &config.ServiceConfig{
					Endpoint: addr,
					TLS:      config.TLSConfig{Insecure: true},
				}
			},
		},
		{
			name: "tls_valid_ca",
			clientCfg: func(addr string) *config.ServiceConfig {
				return &config.ServiceConfig{
					Endpoint: addr,
					TLS:      config.TLSConfig{CACert: caCertFile, ClientCert: clientCertFile, ClientKey: clientKeyFile, ServerName: "crypto.test.example.com"},
				}
			},
			wantErr: false,
		},
		{
			name: "tls_missing_ca",
			clientCfg: func(addr string) *config.ServiceConfig {
				return &config.ServiceConfig{
					Endpoint: addr,
					TLS:      config.TLSConfig{Insecure: false}, // no CA → uses system roots
				}
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var addr string
			if tt.name == "tls_insecure" {
				// TLS server — insecure client can still connect when server has TLS
				// because insecure.NewCredentials() bypasses TLS entirely.
				// Use a plain (non-TLS) server for the insecure case to keep it simple.
				addr = startInsecureServer(t, server)
			} else {
				addr = startmTLSServer(t, server, serverCertFile, serverKeyFile, clientCaCertFile)
			}

			cfg := tt.clientCfg(addr)
			conn, err := dial.Connect(cfg, auth.NewStaticToken(token))
			require.NoError(t, err)
			t.Cleanup(func() { conn.Close() })

			client := services.NewCryptoServiceClient(conn)
			// For the wrong-token server, pass expected="" so checkAuth will fail.
			// But we only care about TLS errors here, so override with a fresh server
			// that doesn't do auth.
			_, callErr := client.Encrypt(context.Background(), encryptRequest())

			if tt.wantErr {
				require.Error(t, callErr)
			} else {
				require.NoError(t, callErr)
			}
		})
	}
}
