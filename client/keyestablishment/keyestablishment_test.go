package keyestablishment

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/agile-crypto/citius-api-go/gen/go/messages"
	"github.com/agile-crypto/citius-api-go/gen/go/services"
	"github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-go-sdk/client/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// ── Mock server ───────────────────────────────────────────────────────────────

type mockKEServer struct {
	services.UnsafeKeyEstablishmentServiceServer
	mu   sync.Mutex
	reqs []any
}

var _ services.KeyEstablishmentServiceServer = (*mockKEServer)(nil)

func (m *mockKEServer) capture(req any) {
	m.mu.Lock()
	m.reqs = append(m.reqs, req)
	m.mu.Unlock()
}

func lastReq[T any](m *mockKEServer) T {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reqs[len(m.reqs)-1].(T)
}

func (m *mockKEServer) WrapKey(_ context.Context, req *messages.WrapKeyRequest) (*messages.WrapKeyResponse, error) {
	m.capture(req)
	return &messages.WrapKeyResponse{}, nil
}

func (m *mockKEServer) UnwrapKey(_ context.Context, req *messages.UnwrapKeyRequest) (*messages.UnwrapKeyResponse, error) {
	m.capture(req)
	return &messages.UnwrapKeyResponse{}, nil
}

func (m *mockKEServer) DeriveKey(_ context.Context, req *messages.DeriveKeyRequest) (*messages.DeriveKeyResponse, error) {
	m.capture(req)
	return &messages.DeriveKeyResponse{}, nil
}

func (m *mockKEServer) KeyAgreement(_ context.Context, req *messages.KeyAgreementRequest) (*messages.KeyAgreementResponse, error) {
	m.capture(req)
	return &messages.KeyAgreementResponse{}, nil
}

func (m *mockKEServer) EncapsulateKey(_ context.Context, req *messages.EncapsulateKeyRequest) (*messages.EncapsulateKeyResponse, error) {
	m.capture(req)
	return &messages.EncapsulateKeyResponse{}, nil
}

func (m *mockKEServer) DecapsulateKey(_ context.Context, req *messages.DecapsulateKeyRequest) (*messages.DecapsulateKeyResponse, error) {
	m.capture(req)
	return &messages.DecapsulateKeyResponse{}, nil
}

// ── Test helpers ──────────────────────────────────────────────────────────────

func startServer(t *testing.T) (*grpc.ClientConn, *mockKEServer) {
	t.Helper()
	mock := &mockKEServer{}
	gs := grpc.NewServer()
	services.RegisterKeyEstablishmentServiceServer(gs, mock)
	lis, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)
	go gs.Serve(lis) //nolint:errcheck
	t.Cleanup(gs.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn, mock
}

// ── Config loading test ───────────────────────────────────────────────────────

func TestConfig_Load(t *testing.T) {
	ctx := context.Background()
	cfg, err := config.Load(ctx, "testdata/config.yaml")
	require.NoError(t, err)
	svc, err := cfg.Resolve(ctx, config.ServiceKeyEstablishment)
	require.NoError(t, err)
	require.NotNil(t, svc)
	assert.True(t, svc.TLS.Insecure)
	assert.False(t, svc.Auth.Enabled)
}

// ── WrapKey ───────────────────────────────────────────────────────────────────

func TestWrapKey(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name                string
		req                 *WrapKeyRequest
		wantKeyToWrapName   string
		wantWrappingKeyName string
		wantFormat          types.WrapFormat
		wantParamsSet       bool
		wantUserCtx         bool
	}{
		{
			name:                "with_no_params",
			req:                 NewWrapKeyRequest("target-key", "wrap-key", types.WrapFormat_WRAP_FORMAT_PKCS1).WithNoParams(),
			wantKeyToWrapName:   "target-key",
			wantWrappingKeyName: "wrap-key",
			wantFormat:          types.WrapFormat_WRAP_FORMAT_PKCS1,
			wantParamsSet:       true,
		},
		{
			name:          "with_ka_wrap_params",
			req:           NewWrapKeyRequest("k1", "k2", types.WrapFormat_WRAP_FORMAT_PKCS1).WithKaWrapParams(&types.KeyAgreementWrapParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_gost_wrap_params",
			req:           NewWrapKeyRequest("k1", "k2", types.WrapFormat_WRAP_FORMAT_PKCS1).WithGostWrapParams(&types.GostWrapOperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_params",
			req:           NewWrapKeyRequest("k1", "k2", types.WrapFormat_WRAP_FORMAT_PKCS1).WithVendorParams(&types.VendorWrapParams{}),
			wantParamsSet: true,
		},
		{
			name:        "with_user_context",
			req:         NewWrapKeyRequest("k1", "k2", types.WrapFormat_WRAP_FORMAT_PKCS1).WithNoParams().WithUserContext(map[string]string{"app": "test"}),
			wantUserCtx: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.WrapKey(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.WrapKeyRequest](mock)
			if tt.wantKeyToWrapName != "" {
				assert.Equal(t, tt.wantKeyToWrapName, got.KeyToWrapName)
			}
			if tt.wantWrappingKeyName != "" {
				assert.Equal(t, tt.wantWrappingKeyName, got.WrappingKeyName)
			}
			if tt.wantFormat != 0 {
				assert.Equal(t, tt.wantFormat, got.Format)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
			if tt.wantUserCtx {
				assert.NotEmpty(t, got.UserContext)
			}
		})
	}
}

// ── UnwrapKey ─────────────────────────────────────────────────────────────────

func TestUnwrapKey(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	meta := &messages.OperationMetadata{}
	wrappedKey := []byte("wrapped-key-bytes")

	tests := []struct {
		name                 string
		req                  *UnwrapKeyRequest
		wantWrappingKeyName  string
		wantUnwrappedKeyName string
		wantParamsSet        bool
	}{
		{
			name:                 "with_no_params",
			req:                  NewUnwrapKeyRequest(wrappedKey, "wk", "uk", "tmpl", types.WrapFormat_WRAP_FORMAT_PKCS1, meta).WithNoParams(),
			wantWrappingKeyName:  "wk",
			wantUnwrappedKeyName: "uk",
			wantParamsSet:        true,
		},
		{
			name:          "with_ka_wrap_params",
			req:           NewUnwrapKeyRequest(wrappedKey, "wk", "uk", "tmpl", types.WrapFormat_WRAP_FORMAT_PKCS1, meta).WithKaWrapParams(&types.KeyAgreementWrapParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_params",
			req:           NewUnwrapKeyRequest(wrappedKey, "wk", "uk", "tmpl", types.WrapFormat_WRAP_FORMAT_PKCS1, meta).WithVendorParams(&types.VendorWrapParams{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.UnwrapKey(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.UnwrapKeyRequest](mock)
			if tt.wantWrappingKeyName != "" {
				assert.Equal(t, tt.wantWrappingKeyName, got.WrappingKeyName)
			}
			if tt.wantUnwrappedKeyName != "" {
				assert.Equal(t, tt.wantUnwrappedKeyName, got.UnwrappedKeyName)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── DeriveKey ─────────────────────────────────────────────────────────────────

func TestDeriveKey(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name               string
		req                *DeriveKeyRequest
		wantBaseKeyName    string
		wantDerivedKeyName string
		wantPolicy         string
		wantParamsSet      bool
	}{
		{
			name:               "required_only",
			req:                NewDeriveKeyRequest("base-key", "derived-key"),
			wantBaseKeyName:    "base-key",
			wantDerivedKeyName: "derived-key",
		},
		{
			name:       "with_policy",
			req:        NewDeriveKeyRequest("bk", "dk").WithPolicy("my-policy"),
			wantPolicy: "my-policy",
		},
		{
			name:          "with_hkdf_params",
			req:           NewDeriveKeyRequest("bk", "dk").WithHkdfParams(&types.HkdfOperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_pbkdf2_params",
			req:           NewDeriveKeyRequest("bk", "dk").WithPbkdf2Params(&types.Pbkdf2OperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_argon2_params",
			req:           NewDeriveKeyRequest("bk", "dk").WithArgon2Params(&types.Argon2OperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_ecdh_params",
			req:           NewDeriveKeyRequest("bk", "dk").WithEcdhParams(&types.EcdhOperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_x942dh_params",
			req:           NewDeriveKeyRequest("bk", "dk").WithX942DhParams(&types.X942DhOperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_tls_prf_params",
			req:           NewDeriveKeyRequest("bk", "dk").WithTlsPrfParams(&types.TlsPrfOperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_tls12_kdf_params",
			req:           NewDeriveKeyRequest("bk", "dk").WithTls12KdfParams(&types.Tls12KdfOperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_sp800108_params",
			req:           NewDeriveKeyRequest("bk", "dk").WithSp800108Params(&types.Sp800108OperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_gost_kdf_params",
			req:           NewDeriveKeyRequest("bk", "dk").WithGostKdfParams(&types.GostKdfOperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_x3dh_params",
			req:           NewDeriveKeyRequest("bk", "dk").WithX3DhParams(&types.X3DhOperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_params",
			req:           NewDeriveKeyRequest("bk", "dk").WithVendorParams(&types.VendorKdfParams{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.DeriveKey(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.DeriveKeyRequest](mock)
			if tt.wantBaseKeyName != "" {
				assert.Equal(t, tt.wantBaseKeyName, got.BaseKeyName)
			}
			if tt.wantDerivedKeyName != "" {
				assert.Equal(t, tt.wantDerivedKeyName, got.DerivedKeyName)
			}
			if tt.wantPolicy != "" {
				require.NotNil(t, got.Policy)
				assert.Equal(t, tt.wantPolicy, *got.Policy)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.KdfParams)
			}
		})
	}
}

// ── KeyAgreement ──────────────────────────────────────────────────────────────

func TestKeyAgreement(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name                     string
		req                      *KeyAgreementRequest
		wantPrivateKeyName       string
		wantSharedSecretName     string
		wantSharedSecretTemplate string
		wantParamsSet            bool
	}{
		{
			name:                 "required_only",
			req:                  NewKeyAgreementRequest("private-key", []byte("peer-pub-key"), "shared-secret"),
			wantPrivateKeyName:   "private-key",
			wantSharedSecretName: "shared-secret",
		},
		{
			name:                     "with_shared_secret_template",
			req:                      NewKeyAgreementRequest("pk", []byte("pub"), "ss").WithSharedSecretTemplateId("tmpl-1"),
			wantSharedSecretTemplate: "tmpl-1",
		},
		{
			name:          "with_ecdh_params",
			req:           NewKeyAgreementRequest("pk", []byte("pub"), "ss").WithEcdhParams(&types.EcdhOperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_x942dh_params",
			req:           NewKeyAgreementRequest("pk", []byte("pub"), "ss").WithX942DhParams(&types.X942DhOperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_x3dh_params",
			req:           NewKeyAgreementRequest("pk", []byte("pub"), "ss").WithX3DhParams(&types.X3DhOperationParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_params",
			req:           NewKeyAgreementRequest("pk", []byte("pub"), "ss").WithVendorParams(&types.VendorKdfParams{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.KeyAgreement(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.KeyAgreementRequest](mock)
			if tt.wantPrivateKeyName != "" {
				assert.Equal(t, tt.wantPrivateKeyName, got.PrivateKeyName)
			}
			if tt.wantSharedSecretName != "" {
				assert.Equal(t, tt.wantSharedSecretName, got.SharedSecretName)
			}
			assert.Equal(t, tt.wantSharedSecretTemplate, got.SharedSecretTemplateId)
			if tt.wantParamsSet {
				assert.NotNil(t, got.AgreementParams)
			}
		})
	}
}

// ── EncapsulateKey ────────────────────────────────────────────────────────────

func TestEncapsulateKey(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name                    string
		req                     *EncapsulateKeyRequest
		wantRecipientPubKeyName string
		wantSharedSecretName    string
		wantUserCtx             bool
	}{
		{
			name:                    "required_only",
			req:                     NewEncapsulateKeyRequest("recipient-pub", "shared-secret", "tmpl-1"),
			wantRecipientPubKeyName: "recipient-pub",
			wantSharedSecretName:    "shared-secret",
		},
		{
			name:        "with_user_context",
			req:         NewEncapsulateKeyRequest("recipient-pub", "shared-secret", "tmpl-1").WithUserContext(map[string]string{"app": "kem"}),
			wantUserCtx: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.EncapsulateKey(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.EncapsulateKeyRequest](mock)
			if tt.wantRecipientPubKeyName != "" {
				assert.Equal(t, tt.wantRecipientPubKeyName, got.RecipientPublicKeyName)
			}
			if tt.wantSharedSecretName != "" {
				assert.Equal(t, tt.wantSharedSecretName, got.SharedSecretName)
			}
			if tt.wantUserCtx {
				assert.NotEmpty(t, got.UserContext)
			}
		})
	}
}

// ── DecapsulateKey ────────────────────────────────────────────────────────────

func TestDecapsulateKey(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	meta := &messages.OperationMetadata{}

	tests := []struct {
		name               string
		req                *DecapsulateKeyRequest
		wantPrivateKeyName string
		wantSharedSecret   string
		wantUserCtx        bool
	}{
		{
			name:               "required_only",
			req:                NewDecapsulateKeyRequest("private-key", []byte("ciphertext"), "shared-secret", "tmpl-1", meta),
			wantPrivateKeyName: "private-key",
			wantSharedSecret:   "shared-secret",
		},
		{
			name:        "with_user_context",
			req:         NewDecapsulateKeyRequest("pk", []byte("ct"), "ss", "tmpl", meta).WithUserContext(map[string]string{"app": "kem"}),
			wantUserCtx: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.DecapsulateKey(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.DecapsulateKeyRequest](mock)
			if tt.wantPrivateKeyName != "" {
				assert.Equal(t, tt.wantPrivateKeyName, got.PrivateKeyName)
			}
			if tt.wantSharedSecret != "" {
				assert.Equal(t, tt.wantSharedSecret, got.SharedSecretName)
			}
			if tt.wantUserCtx {
				assert.NotEmpty(t, got.UserContext)
			}
		})
	}
}
