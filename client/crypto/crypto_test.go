package crypto

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.ibm.com/citius/go-sdk/client/common"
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
	ctx := context.Background()
	cfg, err := config.Load(ctx, "testdata/config.yaml")
	require.NoError(t, err)
	svc, err := cfg.Resolve(ctx, config.ServiceCrypto)
	require.NoError(t, err)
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

	tweakFor100 := make([]byte, 16)
	binary.LittleEndian.PutUint64(tweakFor100, 100)

	tests := []struct {
		name        string
		req         *EncryptRequest
		wantKeyName string
		wantUserCtx bool
		checkScope  func(*testing.T, *messages.EncryptRequest)
	}{
		{
			name:        "with_no_params",
			req:         NewEncryptRequest("k1", []byte("data")),
			wantKeyName: "k1",
			checkScope: func(t *testing.T, got *messages.EncryptRequest) {
				_, ok := got.ScopeParams.(*messages.EncryptRequest_NoParams)
				assert.True(t, ok, "expected NoParams scope")
			},
		},
		{
			name: "with_aead_params",
			req:  NewEncryptRequest("k2", []byte("data")).WithAeadParams([]byte("aad")),
			checkScope: func(t *testing.T, got *messages.EncryptRequest) {
				p, ok := got.ScopeParams.(*messages.EncryptRequest_AeadParams)
				require.True(t, ok, "expected AeadParams scope")
				assert.Equal(t, []byte("aad"), p.AeadParams.Aad)
			},
		},
		{
			name: "with_xts_params",
			req:  NewEncryptRequest("k3", []byte("data")).WithDiskEncryptionParams(100),
			checkScope: func(t *testing.T, got *messages.EncryptRequest) {
				p, ok := got.ScopeParams.(*messages.EncryptRequest_XtsParams)
				require.True(t, ok, "expected XtsParams scope")
				assert.Equal(t, tweakFor100, p.XtsParams.Tweak)
			},
		},
		{
			name: "with_asymmetric_params",
			req:  NewEncryptRequest("k4", []byte("data")).WithAsymmetricParams([]byte("label")),
			checkScope: func(t *testing.T, got *messages.EncryptRequest) {
				p, ok := got.ScopeParams.(*messages.EncryptRequest_AsymmetricParams)
				require.True(t, ok, "expected AsymmetricParams scope")
				assert.Equal(t, []byte("label"), p.AsymmetricParams.Label)
			},
		},
		{
			name: "with_vendor_params",
			req:  vendorReq,
			checkScope: func(t *testing.T, got *messages.EncryptRequest) {
				p, ok := got.ScopeParams.(*messages.EncryptRequest_VendorParams)
				require.True(t, ok, "expected VendorParams scope")
				assert.Equal(t, "vendor", p.VendorParams.Params.Vendor)
				assert.Equal(t, "RSA-PSS", p.VendorParams.Params.AlgorithmName)
				assert.NotNil(t, p.VendorParams.Params.Params)
			},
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
			if tt.checkScope != nil {
				tt.checkScope(t, got)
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

	meta := NewMetadata(0, "")
	vendorReq, err := NewDecryptRequest("k5", []byte("cipher"), meta).WithVendorParams("vendor", "RSA-OAEP")
	require.NoError(t, err)

	tweakFor100 := make([]byte, 16)
	binary.LittleEndian.PutUint64(tweakFor100, 100)

	tests := []struct {
		name        string
		req         *DecryptRequest
		wantKeyName string
		checkScope  func(*testing.T, *messages.DecryptRequest)
	}{
		{
			name:        "with_no_params",
			req:         NewDecryptRequest("k1", []byte("cipher"), meta),
			wantKeyName: "k1",
			checkScope: func(t *testing.T, got *messages.DecryptRequest) {
				_, ok := got.ScopeParams.(*messages.DecryptRequest_NoParams)
				assert.True(t, ok, "expected NoParams scope")
			},
		},
		{
			name: "with_aead_params",
			req:  NewDecryptRequest("k2", []byte("cipher"), meta).WithAeadParams([]byte("aad")),
			checkScope: func(t *testing.T, got *messages.DecryptRequest) {
				p, ok := got.ScopeParams.(*messages.DecryptRequest_AeadParams)
				require.True(t, ok, "expected AeadParams scope")
				assert.Equal(t, []byte("aad"), p.AeadParams.Aad)
			},
		},
		{
			name: "with_disk_encryption_params",
			req:  NewDecryptRequest("k3", []byte("cipher"), meta).WithDiskEncryptionParams(100),
			checkScope: func(t *testing.T, got *messages.DecryptRequest) {
				p, ok := got.ScopeParams.(*messages.DecryptRequest_XtsParams)
				require.True(t, ok, "expected XtsParams scope")
				assert.Equal(t, tweakFor100, p.XtsParams.Tweak)
			},
		},
		{
			name: "with_asymmetric_params",
			req:  NewDecryptRequest("k4", []byte("cipher"), meta).WithAsymmetricParams([]byte("label")),
			checkScope: func(t *testing.T, got *messages.DecryptRequest) {
				p, ok := got.ScopeParams.(*messages.DecryptRequest_AsymmetricParams)
				require.True(t, ok, "expected AsymmetricParams scope")
				assert.Equal(t, []byte("label"), p.AsymmetricParams.Label)
			},
		},
		{
			name: "with_vendor_params",
			req:  vendorReq,
			checkScope: func(t *testing.T, got *messages.DecryptRequest) {
				p, ok := got.ScopeParams.(*messages.DecryptRequest_VendorParams)
				require.True(t, ok, "expected VendorParams scope")
				assert.Equal(t, "vendor", p.VendorParams.Params.Vendor)
				assert.Equal(t, "RSA-OAEP", p.VendorParams.Params.AlgorithmName)
			},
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
			if tt.checkScope != nil {
				tt.checkScope(t, got)
			}
		})
	}
}

// ── Sign ──────────────────────────────────────────────────────────────────────

func TestSign(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	vendorReq, err := NewSignRequest("k3", []byte("input")).WithVendorParams("vendor", "Ed25519")
	require.NoError(t, err)

	tests := []struct {
		name        string
		req         *SignRequest
		wantKeyName string
		wantUserCtx bool
		checkScope  func(*testing.T, *messages.SignRequest)
	}{
		{
			name:        "with_no_params",
			req:         NewSignRequest("k1", []byte("input")),
			wantKeyName: "k1",
			checkScope: func(t *testing.T, got *messages.SignRequest) {
				_, ok := got.ScopeParams.(*messages.SignRequest_NoContext)
				assert.True(t, ok, "expected NoContext scope")
			},
		},
		{
			name: "with_domain_params",
			req:  NewSignRequest("k2", []byte("input")).WithContextParams([]byte("my-protocol")),
			checkScope: func(t *testing.T, got *messages.SignRequest) {
				p, ok := got.ScopeParams.(*messages.SignRequest_DomainContext)
				require.True(t, ok, "expected DomainContext scope")
				assert.Equal(t, []byte("my-protocol"), p.DomainContext.Context)
			},
		},
		{
			name: "with_vendor_params",
			req:  vendorReq,
			checkScope: func(t *testing.T, got *messages.SignRequest) {
				p, ok := got.ScopeParams.(*messages.SignRequest_VendorContext)
				require.True(t, ok, "expected VendorContext scope")
				assert.Equal(t, "vendor", p.VendorContext.Params.Vendor)
				assert.Equal(t, "Ed25519", p.VendorContext.Params.AlgorithmName)
			},
		},
		{
			name:        "with_user_context",
			req:         NewSignRequest("k4", []byte("input")).WithUserContext(map[string]string{"env": "prod"}),
			wantUserCtx: true,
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
			if tt.checkScope != nil {
				tt.checkScope(t, got)
			}
			if tt.wantUserCtx {
				assert.NotEmpty(t, got.UserContext)
			}
		})
	}
}

// ── Verify ────────────────────────────────────────────────────────────────────

func TestVerify(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	meta := NewMetadata(0, "")

	vendorReq, err := NewVerifyRequest("k3", []byte("input"), []byte("sig"), meta).WithVendorParams("vendor", "Ed25519")
	require.NoError(t, err)

	tests := []struct {
		name       string
		req        *VerifyRequest
		checkScope func(*testing.T, *messages.VerifyRequest)
	}{
		{
			name: "with_no_params",
			req:  NewVerifyRequest("k1", []byte("input"), []byte("sig"), meta),
			checkScope: func(t *testing.T, got *messages.VerifyRequest) {
				_, ok := got.ScopeParams.(*messages.VerifyRequest_NoContext)
				assert.True(t, ok, "expected NoContext scope")
			},
		},
		{
			name: "with_domain_params",
			req:  NewVerifyRequest("k2", []byte("input"), []byte("sig"), meta).WithContextParams([]byte("my-protocol")),
			checkScope: func(t *testing.T, got *messages.VerifyRequest) {
				p, ok := got.ScopeParams.(*messages.VerifyRequest_DomainContext)
				require.True(t, ok, "expected DomainContext scope")
				assert.Equal(t, []byte("my-protocol"), p.DomainContext.Context)
			},
		},
		{
			name: "with_vendor_params",
			req:  vendorReq,
			checkScope: func(t *testing.T, got *messages.VerifyRequest) {
				p, ok := got.ScopeParams.(*messages.VerifyRequest_VendorContext)
				require.True(t, ok, "expected VendorContext scope")
				assert.Equal(t, "vendor", p.VendorContext.Params.Vendor)
				assert.Equal(t, "Ed25519", p.VendorContext.Params.AlgorithmName)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.Verify(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.VerifyRequest](mock)
			if tt.checkScope != nil {
				tt.checkScope(t, got)
			}
		})
	}
}

// ── DigestSign ────────────────────────────────────────────────────────────────

func TestDigestSign(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	vendorReq, err := NewDigestSignRequest("k3", []byte("digest"), types.HashAlgorithm_HASH_ALGORITHM_SHA256).WithVendorParams("vendor", "Ed25519")
	require.NoError(t, err)
	tests := []struct {
		name        string
		req         *DigestSignRequest
		wantKeyName string
		wantOID     string
		checkScope  func(*testing.T, *messages.DigestSignRequest)
	}{
		{
			name:        "with_no_context",
			req:         NewDigestSignRequest("k1", []byte("digest"), types.HashAlgorithm_HASH_ALGORITHM_SHA256),
			wantKeyName: "k1",
			checkScope: func(t *testing.T, got *messages.DigestSignRequest) {
				_, ok := got.ScopeParams.(*messages.DigestSignRequest_NoContext)
				assert.True(t, ok, "expected NoContext scope")
			},
		},
		{
			name: "with_domain_context",
			req:  NewDigestSignRequest("k2", []byte("digest"), types.HashAlgorithm_HASH_ALGORITHM_SHA256).WithContextParams([]byte("my-protocol")),
			checkScope: func(t *testing.T, got *messages.DigestSignRequest) {
				p, ok := got.ScopeParams.(*messages.DigestSignRequest_DomainContext)
				require.True(t, ok, "expected DomainContext scope")
				assert.Equal(t, []byte("my-protocol"), p.DomainContext.Context)
			},
		},
		{
			name: "with_vendor_context",
			req:  vendorReq,
			checkScope: func(t *testing.T, got *messages.DigestSignRequest) {
				p, ok := got.ScopeParams.(*messages.DigestSignRequest_VendorContext)
				require.True(t, ok, "expected VendorContext scope")
				assert.Equal(t, "vendor", p.VendorContext.Params.Vendor)
				assert.Equal(t, "Ed25519", p.VendorContext.Params.AlgorithmName)
			},
		},
		{
			name:    "with_hash_algorithm_oid",
			req:     NewDigestSignRequest("k4", []byte("digest"), types.HashAlgorithm_HASH_ALGORITHM_SHA256, WithHashAlgorithmOID("2.16.840.1.101.3.4.2.1")),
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
			if tt.checkScope != nil {
				tt.checkScope(t, got)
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

	meta := NewMetadata(0, "")

	vendorReq, err := NewDigestVerifyRequest("k3", []byte("digest"), []byte("sig"), meta, types.HashAlgorithm_HASH_ALGORITHM_SHA256).WithVendorParams("vendor", "Ed25519")
	require.NoError(t, err)

	tests := []struct {
		name       string
		req        *DigestVerifyRequest
		wantOID    string
		checkScope func(*testing.T, *messages.DigestVerifyRequest)
	}{
		{
			name: "with_no_context",
			req:  NewDigestVerifyRequest("k1", []byte("digest"), []byte("sig"), meta, types.HashAlgorithm_HASH_ALGORITHM_SHA256),
			checkScope: func(t *testing.T, got *messages.DigestVerifyRequest) {
				_, ok := got.ScopeParams.(*messages.DigestVerifyRequest_NoContext)
				assert.True(t, ok, "expected NoContext scope")
			},
		},
		{
			name:    "with_hash_oid",
			req:     NewDigestVerifyRequest("k2", []byte("digest"), []byte("sig"), meta, types.HashAlgorithm_HASH_ALGORITHM_SHA256, WithHashAlgorithmOID("2.16.840.1.101.3.4.2.1")),
			wantOID: "2.16.840.1.101.3.4.2.1",
		},
		{
			name: "with_domain_context",
			req:  NewDigestVerifyRequest("k2", []byte("digest"), []byte("sig"), meta, types.HashAlgorithm_HASH_ALGORITHM_SHA256).WithContextParams([]byte("my-protocol")),
			checkScope: func(t *testing.T, got *messages.DigestVerifyRequest) {
				p, ok := got.ScopeParams.(*messages.DigestVerifyRequest_DomainContext)
				require.True(t, ok, "expected DomainContext scope")
				assert.Equal(t, []byte("my-protocol"), p.DomainContext.Context)
			},
		},
		{
			name: "with_vendor_context",
			req:  vendorReq,
			checkScope: func(t *testing.T, got *messages.DigestVerifyRequest) {
				p, ok := got.ScopeParams.(*messages.DigestVerifyRequest_VendorContext)
				require.True(t, ok, "expected VendorContext scope")
				assert.Equal(t, "vendor", p.VendorContext.Params.Vendor)
				assert.Equal(t, "Ed25519", p.VendorContext.Params.AlgorithmName)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.DigestVerify(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.DigestVerifyRequest](mock)
			if tt.checkScope != nil {
				tt.checkScope(t, got)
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

	vendorReq, err := NewGenerateMACRequest("k3", []byte("msg")).WithVendorParams("vendor", "HMAC")
	require.NoError(t, err)
	tests := []struct {
		name        string
		req         *GenerateMACRequest
		wantKeyName string
		checkScope  func(*testing.T, *messages.GenerateMACRequest)
	}{
		{
			name:        "with_no_params",
			req:         NewGenerateMACRequest("k1", []byte("msg")),
			wantKeyName: "k1",
			checkScope: func(t *testing.T, got *messages.GenerateMACRequest) {
				_, ok := got.ScopeParams.(*messages.GenerateMACRequest_NoParams)
				assert.True(t, ok, "expected NoParams scope")
			},
		},
		{
			name: "with_vendor_params",
			req:  vendorReq,
			checkScope: func(t *testing.T, got *messages.GenerateMACRequest) {
				p, ok := got.ScopeParams.(*messages.GenerateMACRequest_VendorParams)
				require.True(t, ok, "expected VendorParams scope")
				assert.Equal(t, "vendor", p.VendorParams.Params.Vendor)
				assert.Equal(t, "HMAC", p.VendorParams.Params.AlgorithmName)
			},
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
			if tt.checkScope != nil {
				tt.checkScope(t, got)
			}
		})
	}
}

// ── VerifyMAC ─────────────────────────────────────────────────────────────────

func TestVerifyMAC(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	meta := NewMetadata(0, "")

	vendorReq, err := NewVerifyMACRequest("k3", []byte("msg"), []byte("mac"), meta).WithVendorParams("vendor", "HMAC")
	require.NoError(t, err)
	tests := []struct {
		name        string
		req         *VerifyMACRequest
		wantKeyName string
		checkScope  func(*testing.T, *messages.VerifyMACRequest)
	}{
		{
			name:        "with_no_params",
			req:         NewVerifyMACRequest("k1", []byte("msg"), []byte("mac"), meta),
			wantKeyName: "k1",
			checkScope: func(t *testing.T, got *messages.VerifyMACRequest) {
				_, ok := got.ScopeParams.(*messages.VerifyMACRequest_NoParams)
				assert.True(t, ok, "expected NoParams scope")
			},
		},
		{
			name: "with_vendor_params",
			req:  vendorReq,
			checkScope: func(t *testing.T, got *messages.VerifyMACRequest) {
				p, ok := got.ScopeParams.(*messages.VerifyMACRequest_VendorParams)
				require.True(t, ok, "expected VendorParams scope")
				assert.Equal(t, "vendor", p.VendorParams.Params.Vendor)
				assert.Equal(t, "HMAC", p.VendorParams.Params.AlgorithmName)
			},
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
			if tt.checkScope != nil {
				tt.checkScope(t, got)
			}
		})
	}
}

// ── Digest ────────────────────────────────────────────────────────────────────

func TestDigest(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	mustCreateReq := func(data []byte, opts ...Option) *DigestRequest {
		req, err := NewDigestRequest(data, opts...)
		require.NoError(t, err)
		return req
	}

	tests := []struct {
		name              string
		req               *DigestRequest
		wantTemplateId    string
		wantSecurityProps *common.SecurityProperties
		wantPolicyName    string
		wantUserCtx       bool
	}{
		{
			name:           "with_template_id",
			req:            mustCreateReq([]byte("data"), WithTemplateId("sha256-tmpl")),
			wantTemplateId: "sha256-tmpl",
		},
		{
			name:           "with_policy",
			req:            mustCreateReq([]byte("data"), WithPolicy("policy")),
			wantPolicyName: "policy",
		},
		{
			name:              "with_security_props",
			req:               mustCreateReq([]byte("data"), WithSecurityProperties(&common.SecurityProperties{SecurityStrength: 128})),
			wantSecurityProps: &common.SecurityProperties{SecurityStrength: 128},
		},
		{
			name:        "with_user_context",
			req:         mustCreateReq([]byte("data"), WithTemplateId("t")).WithUserContext(map[string]string{"k": "v"}),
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
			if tt.wantSecurityProps != nil {
				scopeSpec, ok := got.AlgorithmSelection.(*messages.DigestRequest_ScopeSpec)
				require.True(t, ok)
				hashSpec, ok := scopeSpec.ScopeSpec.ScopeSpec.(*types.ScopeSpecification_Hash)
				require.True(t, ok)
				assert.Equal(t, tt.wantSecurityProps.ToProto(), hashSpec.Hash.Security)
			}
			assert.Equal(t, tt.wantPolicyName, got.PolicyName)
			if tt.wantUserCtx {
				assert.NotEmpty(t, got.UserContext)
			}
		})
	}
}

func TestDigest_FailsIfMissingParams(t *testing.T) {
	req, err := NewDigestRequest([]byte("data"))
	require.Error(t, err)
	assert.Nil(t, req)
}

func TestDigest_FailsIfTemplateIdWithOtherParams(t *testing.T) {
	// TODO: Update when API supports optional template IDs together with scope spec
	_, err := NewDigestRequest([]byte("data"), WithTemplateId("t"), WithPolicy("p"))
	require.Error(t, err)
	_, err = NewDigestRequest([]byte("data"), WithTemplateId("t"), WithSecurityProperties(&common.SecurityProperties{SecurityStrength: 128}))
	require.Error(t, err)
}

// ── Xof ───────────────────────────────────────────────────────────────────────

func TestXof(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	mustCreateReq := func(data []byte, outputLen uint32, opts ...Option) *XofRequest {
		req, err := NewXofRequest(data, outputLen, opts...)
		require.NoError(t, err)
		return req
	}
	tests := []struct {
		name              string
		req               *XofRequest
		wantOutputLen     uint32
		wantTemplateId    string
		wantSecurityProps *common.SecurityProperties
		wantPolicyName    string
	}{
		{
			name:           "with_template_id",
			req:            mustCreateReq([]byte("data"), 32, WithTemplateId("shake256")),
			wantOutputLen:  32,
			wantTemplateId: "shake256",
		},
		{
			name:              "with_security_props",
			req:               mustCreateReq([]byte("data"), 64, WithSecurityProperties(&common.SecurityProperties{SecurityStrength: 128})),
			wantOutputLen:     64,
			wantSecurityProps: &common.SecurityProperties{SecurityStrength: 128},
		},
		{
			name:           "with_policy",
			req:            mustCreateReq([]byte("data"), 64, WithPolicy("pol")),
			wantOutputLen:  64,
			wantPolicyName: "pol",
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
			if tt.wantSecurityProps != nil {
				scopeSpec, ok := got.AlgorithmSelection.(*messages.XofRequest_ScopeSpec)
				require.True(t, ok)
				hashSpec, ok := scopeSpec.ScopeSpec.ScopeSpec.(*types.ScopeSpecification_Hash)
				require.True(t, ok)
				assert.Equal(t, tt.wantSecurityProps.ToProto(), hashSpec.Hash.Security)
			}
			assert.Equal(t, tt.wantPolicyName, got.PolicyName)
		})
	}
}

func TestXof_FailsIfMissingParams(t *testing.T) {
	req, err := NewXofRequest([]byte("data"), 32)
	require.Error(t, err)
	assert.Nil(t, req)
}

func TestXof_FailsIfTemplateIdWithOtherParams(t *testing.T) {
	// TODO: Update when API supports optional template IDs together with scope spec
	_, err := NewXofRequest([]byte("data"), 32, WithTemplateId("t"), WithPolicy("p"))
	require.Error(t, err)
	_, err = NewXofRequest([]byte("data"), 32, WithTemplateId("t"), WithSecurityProperties(&common.SecurityProperties{SecurityStrength: 128}))
	require.Error(t, err)
}

// ── GenerateRandom ────────────────────────────────────────────────────────────

func TestGenerateRandom(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn, 0)
	ctx := context.Background()

	mustCreateReq := func(numBytes uint32, opts ...Option) *GenerateRandomRequest {
		req, err := NewGenerateRandomRequest(numBytes, opts...)
		require.NoError(t, err)
		return req
	}

	tests := []struct {
		name           string
		req            *GenerateRandomRequest
		wantNumBytes   uint32
		wantProviderId string
		wantPolicy     string
		wantUserCtx    bool
	}{
		{
			name:           "with_provider_id",
			req:            mustCreateReq(16, WithProviderId("hsm-1")),
			wantProviderId: "hsm-1",
			wantNumBytes:   16,
		},
		{
			name:         "with_policy_name",
			req:          mustCreateReq(16, WithPolicy("pol-rng")),
			wantPolicy:   "pol-rng",
			wantNumBytes: 16,
		},
		{
			name:           "with_policy_and_provider_id",
			req:            mustCreateReq(16, WithPolicy("pol-rng"), WithProviderId("hsm-0")),
			wantPolicy:     "pol-rng",
			wantNumBytes:   16,
			wantProviderId: "hsm-0",
		},
		{
			name:           "with_user_context",
			req:            mustCreateReq(16, WithProviderId("hsm-2")).WithUserContext(map[string]string{"src": "test"}),
			wantUserCtx:    true,
			wantNumBytes:   16,
			wantProviderId: "hsm-2",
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
			name:           "required_only",
			req:            NewSeedRandomRequest([]byte("seed-bytes"), "hsm-1"),
			wantProviderId: "hsm-1",
		},
		{
			name:           "with_policy_name",
			req:            NewSeedRandomRequest([]byte("seed"), "hsm-1", WithPolicy("pol-seed")),
			wantPolicy:     "pol-seed",
			wantProviderId: "hsm-1",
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
