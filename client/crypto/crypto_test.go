package crypto

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/services"
	"github.ibm.com/citius/go-sdk/gen/go/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func Test_OperationMetadataPb_ToJSON(t *testing.T) {
	md := &messages.OperationMetadata{
		KeyVersion: 1,
		ProviderOutput: &messages.ProviderOutput{
			AlgorithmOutput: &messages.ProviderOutput_AeadOutput{
				AeadOutput: &messages.AeadOutput{
					Nonce:          []byte("nonce"),
					TagLengthBytes: 12,
				},
			},
		},
		ApiVersion: "1.0",
	}
	md0 := &Metadata{inner: md}
	json, err := md0.GetSystemParamsJSON()
	require.NoError(t, err)
	t.Log(string(json))
}

// ── Mock server ───────────────────────────────────────────────────────────────

type mockCryptoServer struct {
	services.UnsafeCryptoServiceServer
	mu   sync.Mutex
	reqs []any
}

var _ services.CryptoServiceServer = (*mockCryptoServer)(nil)

func (m *mockCryptoServer) capture(req any) {
	m.mu.Lock()
	m.reqs = append(m.reqs, req)
	m.mu.Unlock()
}

func lastReq[T any](m *mockCryptoServer) T {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reqs[len(m.reqs)-1].(T)
}

func (m *mockCryptoServer) Encrypt(_ context.Context, req *messages.EncryptRequest) (*messages.EncryptResponse, error) {
	m.capture(req)
	return &messages.EncryptResponse{}, nil
}

func (m *mockCryptoServer) Decrypt(_ context.Context, req *messages.DecryptRequest) (*messages.DecryptResponse, error) {
	m.capture(req)
	return &messages.DecryptResponse{}, nil
}

func (m *mockCryptoServer) Sign(_ context.Context, req *messages.SignRequest) (*messages.SignResponse, error) {
	m.capture(req)
	return &messages.SignResponse{}, nil
}

func (m *mockCryptoServer) Verify(_ context.Context, req *messages.VerifyRequest) (*messages.VerifyResponse, error) {
	m.capture(req)
	return &messages.VerifyResponse{Valid: true}, nil
}

func (m *mockCryptoServer) DigestSign(_ context.Context, req *messages.DigestSignRequest) (*messages.DigestSignResponse, error) {
	m.capture(req)
	return &messages.DigestSignResponse{}, nil
}

func (m *mockCryptoServer) DigestVerify(_ context.Context, req *messages.DigestVerifyRequest) (*messages.DigestVerifyResponse, error) {
	m.capture(req)
	return &messages.DigestVerifyResponse{Valid: true}, nil
}

func (m *mockCryptoServer) GenerateMAC(_ context.Context, req *messages.GenerateMACRequest) (*messages.GenerateMACResponse, error) {
	m.capture(req)
	return &messages.GenerateMACResponse{}, nil
}

func (m *mockCryptoServer) VerifyMAC(_ context.Context, req *messages.VerifyMACRequest) (*messages.VerifyMACResponse, error) {
	m.capture(req)
	return &messages.VerifyMACResponse{Valid: true}, nil
}

func (m *mockCryptoServer) Digest(_ context.Context, req *messages.DigestRequest) (*messages.DigestResponse, error) {
	m.capture(req)
	return &messages.DigestResponse{}, nil
}

func (m *mockCryptoServer) Xof(_ context.Context, req *messages.XofRequest) (*messages.XofResponse, error) {
	m.capture(req)
	return &messages.XofResponse{}, nil
}

func (m *mockCryptoServer) GenerateRandom(_ context.Context, req *messages.GenerateRandomRequest) (*messages.GenerateRandomResponse, error) {
	m.capture(req)
	return &messages.GenerateRandomResponse{}, nil
}

func (m *mockCryptoServer) SeedRandom(_ context.Context, req *messages.SeedRandomRequest) (*messages.SeedRandomResponse, error) {
	m.capture(req)
	return &messages.SeedRandomResponse{}, nil
}

// ── Test helpers ──────────────────────────────────────────────────────────────

func startServer(t *testing.T) (*grpc.ClientConn, *mockCryptoServer) {
	t.Helper()
	mock := &mockCryptoServer{}
	gs := grpc.NewServer()
	services.RegisterCryptoServiceServer(gs, mock)
	lis, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)
	go gs.Serve(lis) //nolint:errcheck
	t.Cleanup(gs.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	return conn, mock
}

// ── Config loading test ───────────────────────────────────────────────────────

func TestConfig_Load(t *testing.T) {
	cfg, err := config.Load("testdata/config.yaml")
	require.NoError(t, err)
	assert.NotNil(t, cfg.Crypto)
	svc := cfg.Resolve(cfg.Crypto)
	require.NotNil(t, svc)
	assert.True(t, svc.TLS.Insecure)
	assert.False(t, svc.Auth.Enabled)
}

// ── Encrypt ───────────────────────────────────────────────────────────────────

func TestEncrypt(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()
	vendorReq, err := NewEncryptRequest("k5", []byte("data")).WithVendorParams("vendor", "RSA-PSS", WithGenericVendorParams(map[string]any{"param1": "value1"}))
	require.NoError(t, err)

	tests := []struct {
		name          string
		req           *EncryptRequest
		wantKeyName   string
		wantParamsSet bool
		wantUserCtx   bool
	}{
		{
			name:          "with_no_params",
			req:           NewEncryptRequest("k1", []byte("data")),
			wantKeyName:   "k1",
			wantParamsSet: true,
		},
		{
			name:          "with_aead_params",
			req:           NewEncryptRequest("k2", []byte("data")).WithAeadParams([]byte("aad")),
			wantParamsSet: true,
		},
		{
			name:          "with_xts_params",
			req:           NewEncryptRequest("k3", []byte("data")).WithDiskEncryptionParams(100),
			wantParamsSet: true,
		},
		{
			name:          "with_asymmetric_params",
			req:           NewEncryptRequest("k4", []byte("data")).WithAsymmetricParams([]byte("label")),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_params",
			req:           vendorReq,
			wantParamsSet: true,
		},
		{
			name:        "with_user_context",
			req:         NewEncryptRequest("k6", []byte("data")).WithUserContext(map[string]string{"app": "test"}),
			wantUserCtx: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.Encrypt(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.EncryptRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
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

// ── Decrypt ───────────────────────────────────────────────────────────────────

func TestDecrypt(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	meta := &messages.OperationMetadata{}

	tests := []struct {
		name          string
		req           *DecryptRequest
		wantKeyName   string
		wantParamsSet bool
	}{
		{
			name:          "with_no_params",
			req:           NewDecryptRequest("k1", []byte("cipher"), meta).WithNoParams(),
			wantKeyName:   "k1",
			wantParamsSet: true,
		},
		{
			name:          "with_aead_params",
			req:           NewDecryptRequest("k2", []byte("cipher"), meta).WithAeadParams(&types.AeadEncryptParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_xts_params",
			req:           NewDecryptRequest("k3", []byte("cipher"), meta).WithXtsParams(&types.XtsEncryptParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_asymmetric_params",
			req:           NewDecryptRequest("k4", []byte("cipher"), meta).WithAsymmetricParams(&types.AsymmetricEncryptParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_params",
			req:           NewDecryptRequest("k5", []byte("cipher"), meta).WithVendorParams(&types.VendorEncryptionParams{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.Decrypt(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.DecryptRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── Sign ──────────────────────────────────────────────────────────────────────

func TestSign(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	tests := []struct {
		name          string
		req           *SignRequest
		wantKeyName   string
		wantParamsSet bool
	}{
		{
			name:          "with_no_context",
			req:           NewSignRequest("k1", []byte("input")).WithNoContext(),
			wantKeyName:   "k1",
			wantParamsSet: true,
		},
		{
			name:          "with_domain_context",
			req:           NewSignRequest("k2", []byte("input")).WithDomainContext(&types.SignatureDomainContext{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_context",
			req:           NewSignRequest("k3", []byte("input")).WithVendorContext(&types.VendorSignatureContext{}),
			wantParamsSet: true,
		},
		{
			name: "with_user_context",
			req:  NewSignRequest("k4", []byte("input")).WithNoContext().WithUserContext(map[string]string{"env": "prod"}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.Sign(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.SignRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── Verify ────────────────────────────────────────────────────────────────────

func TestVerify(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	meta := &messages.OperationMetadata{}

	tests := []struct {
		name          string
		req           *VerifyRequest
		wantParamsSet bool
	}{
		{
			name:          "with_no_context",
			req:           NewVerifyRequest("k1", []byte("input"), []byte("sig"), meta).WithNoContext(),
			wantParamsSet: true,
		},
		{
			name:          "with_domain_context",
			req:           NewVerifyRequest("k2", []byte("input"), []byte("sig"), meta).WithDomainContext(&types.SignatureDomainContext{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_context",
			req:           NewVerifyRequest("k3", []byte("input"), []byte("sig"), meta).WithVendorContext(&types.VendorSignatureContext{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.Verify(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.VerifyRequest](mock)
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── DigestSign ────────────────────────────────────────────────────────────────

func TestDigestSign(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	tests := []struct {
		name          string
		req           *DigestSignRequest
		wantKeyName   string
		wantParamsSet bool
		wantOID       string
	}{
		{
			name:          "with_no_context",
			req:           NewDigestSignRequest("k1", []byte("digest"), types.HashAlgorithm_HASH_ALGORITHM_SHA256).WithNoContext(),
			wantKeyName:   "k1",
			wantParamsSet: true,
		},
		{
			name:          "with_domain_context",
			req:           NewDigestSignRequest("k2", []byte("digest"), types.HashAlgorithm_HASH_ALGORITHM_SHA256).WithDomainContext(&types.SignatureDomainContext{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_context",
			req:           NewDigestSignRequest("k3", []byte("digest"), types.HashAlgorithm_HASH_ALGORITHM_SHA256).WithVendorContext(&types.VendorSignatureContext{}),
			wantParamsSet: true,
		},
		{
			name:    "with_hash_algorithm_oid",
			req:     NewDigestSignRequest("k4", []byte("digest"), types.HashAlgorithm_HASH_ALGORITHM_SHA256).WithNoContext().WithHashAlgorithmOID("2.16.840.1.101.3.4.2.1"),
			wantOID: "2.16.840.1.101.3.4.2.1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.DigestSign(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.DigestSignRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
			assert.Equal(t, tt.wantOID, got.HashAlgorithmOid)
		})
	}
}

// ── DigestVerify ──────────────────────────────────────────────────────────────

func TestDigestVerify(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	meta := &messages.OperationMetadata{}

	tests := []struct {
		name          string
		req           *DigestVerifyRequest
		wantParamsSet bool
		wantOID       string
	}{
		{
			name:          "with_no_context",
			req:           NewDigestVerifyRequest("k1", []byte("digest"), []byte("sig"), meta, types.HashAlgorithm_HASH_ALGORITHM_SHA256).WithNoContext(),
			wantParamsSet: true,
		},
		{
			name:    "with_hash_oid",
			req:     NewDigestVerifyRequest("k2", []byte("digest"), []byte("sig"), meta, types.HashAlgorithm_HASH_ALGORITHM_SHA256).WithNoContext().WithHashAlgorithmOID("2.16.840.1.101.3.4.2.1"),
			wantOID: "2.16.840.1.101.3.4.2.1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.DigestVerify(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.DigestVerifyRequest](mock)
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
			assert.Equal(t, tt.wantOID, got.HashAlgorithmOid)
		})
	}
}

// ── GenerateMAC ───────────────────────────────────────────────────────────────

func TestGenerateMAC(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	tests := []struct {
		name          string
		req           *GenerateMACRequest
		wantKeyName   string
		wantParamsSet bool
	}{
		{
			name:          "with_no_params",
			req:           NewGenerateMACRequest("k1", []byte("msg")).WithNoParams(),
			wantKeyName:   "k1",
			wantParamsSet: true,
		},
		{
			name:          "with_customizable_params",
			req:           NewGenerateMACRequest("k2", []byte("msg")).WithCustomizableParams(&types.CustomizableMacParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_params",
			req:           NewGenerateMACRequest("k3", []byte("msg")).WithVendorParams(&types.VendorMacParams{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.GenerateMAC(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.GenerateMACRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── VerifyMAC ─────────────────────────────────────────────────────────────────

func TestVerifyMAC(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	meta := &messages.OperationMetadata{}

	tests := []struct {
		name          string
		req           *VerifyMACRequest
		wantKeyName   string
		wantParamsSet bool
	}{
		{
			name:          "with_no_params",
			req:           NewVerifyMACRequest("k1", []byte("msg"), []byte("mac"), meta).WithNoParams(),
			wantKeyName:   "k1",
			wantParamsSet: true,
		},
		{
			name:          "with_customizable_params",
			req:           NewVerifyMACRequest("k2", []byte("msg"), []byte("mac"), meta).WithCustomizableParams(&types.CustomizableMacParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_params",
			req:           NewVerifyMACRequest("k3", []byte("msg"), []byte("mac"), meta).WithVendorParams(&types.VendorMacParams{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.VerifyMAC(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.VerifyMACRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── Digest ────────────────────────────────────────────────────────────────────

func TestDigest(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	tests := []struct {
		name             string
		req              *DigestRequest
		wantTemplateId   string
		wantScopeSpecSet bool
		wantPolicyName   string
		wantUserCtx      bool
	}{
		{
			name:           "with_template_id",
			req:            NewDigestRequest([]byte("data")).WithTemplateId("sha256-tmpl"),
			wantTemplateId: "sha256-tmpl",
		},
		{
			name:             "with_scope_spec",
			req:              NewDigestRequest([]byte("data")).WithScopeSpec(&types.ScopeSpecification{}),
			wantScopeSpecSet: true,
		},
		{
			name:           "with_policy_name",
			req:            NewDigestRequest([]byte("data")).WithTemplateId("t").WithPolicyName("pol-1"),
			wantPolicyName: "pol-1",
		},
		{
			name:        "with_user_context",
			req:         NewDigestRequest([]byte("data")).WithTemplateId("t").WithUserContext(map[string]string{"k": "v"}),
			wantUserCtx: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.Digest(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.DigestRequest](mock)
			if tt.wantTemplateId != "" {
				sel, ok := got.AlgorithmSelection.(*messages.DigestRequest_TemplateId)
				require.True(t, ok)
				assert.Equal(t, tt.wantTemplateId, sel.TemplateId)
			}
			if tt.wantScopeSpecSet {
				assert.NotNil(t, got.AlgorithmSelection)
			}
			assert.Equal(t, tt.wantPolicyName, got.PolicyName)
			if tt.wantUserCtx {
				assert.NotEmpty(t, got.UserContext)
			}
		})
	}
}

// ── Xof ───────────────────────────────────────────────────────────────────────

func TestXof(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	tests := []struct {
		name             string
		req              *XofRequest
		wantOutputLen    uint32
		wantTemplateId   string
		wantScopeSpecSet bool
	}{
		{
			name:           "with_template_id",
			req:            NewXofRequest([]byte("data"), 32).WithTemplateId("shake256"),
			wantOutputLen:  32,
			wantTemplateId: "shake256",
		},
		{
			name:             "with_scope_spec",
			req:              NewXofRequest([]byte("data"), 64).WithScopeSpec(&types.ScopeSpecification{}),
			wantOutputLen:    64,
			wantScopeSpecSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.Xof(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.XofRequest](mock)
			assert.Equal(t, tt.wantOutputLen, got.OutputLengthBytes)
			if tt.wantTemplateId != "" {
				sel, ok := got.AlgorithmSelection.(*messages.XofRequest_TemplateId)
				require.True(t, ok)
				assert.Equal(t, tt.wantTemplateId, sel.TemplateId)
			}
			if tt.wantScopeSpecSet {
				assert.NotNil(t, got.AlgorithmSelection)
			}
		})
	}
}

// ── GenerateRandom ────────────────────────────────────────────────────────────

func TestGenerateRandom(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	tests := []struct {
		name           string
		req            *GenerateRandomRequest
		wantNumBytes   uint32
		wantProviderId string
		wantPolicy     string
		wantUserCtx    bool
	}{
		{
			name:         "required_only",
			req:          NewGenerateRandomRequest(32),
			wantNumBytes: 32,
		},
		{
			name:           "with_provider_id",
			req:            NewGenerateRandomRequest(16).WithProviderId("hsm-1"),
			wantProviderId: "hsm-1",
		},
		{
			name:       "with_policy_name",
			req:        NewGenerateRandomRequest(16).WithPolicyName("pol-rng"),
			wantPolicy: "pol-rng",
		},
		{
			name:        "with_user_context",
			req:         NewGenerateRandomRequest(16).WithUserContext(map[string]string{"src": "test"}),
			wantUserCtx: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.GenerateRandom(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.GenerateRandomRequest](mock)
			if tt.wantNumBytes != 0 {
				assert.Equal(t, tt.wantNumBytes, got.NumBytes)
			}
			assert.Equal(t, tt.wantProviderId, got.ProviderId)
			assert.Equal(t, tt.wantPolicy, got.PolicyName)
			if tt.wantUserCtx {
				assert.NotEmpty(t, got.UserContext)
			}
		})
	}
}

// ── SeedRandom ────────────────────────────────────────────────────────────────

func TestSeedRandom(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	tests := []struct {
		name           string
		req            *SeedRandomRequest
		wantProviderId string
		wantPolicy     string
	}{
		{
			name: "required_only",
			req:  NewSeedRandomRequest([]byte("seed-bytes")),
		},
		{
			name:           "with_provider_id",
			req:            NewSeedRandomRequest([]byte("seed")).WithProviderId("hsm-2"),
			wantProviderId: "hsm-2",
		},
		{
			name:       "with_policy_name",
			req:        NewSeedRandomRequest([]byte("seed")).WithPolicyName("pol-seed"),
			wantPolicy: "pol-seed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.SeedRandom(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.SeedRandomRequest](mock)
			assert.Equal(t, tt.wantProviderId, got.ProviderId)
			assert.Equal(t, tt.wantPolicy, got.PolicyName)
		})
	}
}
