package streamingcrypto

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

type mockStreamingServer struct {
	services.UnsafeStreamingCryptoServiceServer
	mu   sync.Mutex
	reqs []any
}

var _ services.StreamingCryptoServiceServer = (*mockStreamingServer)(nil)

func (m *mockStreamingServer) capture(req any) {
	m.mu.Lock()
	m.reqs = append(m.reqs, req)
	m.mu.Unlock()
}

func lastReq[T any](m *mockStreamingServer) T {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reqs[len(m.reqs)-1].(T)
}

func (m *mockStreamingServer) EncryptInit(_ context.Context, req *messages.EncryptInitRequest) (*messages.EncryptInitResponse, error) {
	m.capture(req)
	return &messages.EncryptInitResponse{}, nil
}

func (m *mockStreamingServer) EncryptUpdate(_ context.Context, req *messages.EncryptUpdateRequest) (*messages.EncryptUpdateResponse, error) {
	m.capture(req)
	return &messages.EncryptUpdateResponse{}, nil
}

func (m *mockStreamingServer) EncryptFinal(_ context.Context, req *messages.EncryptFinalRequest) (*messages.EncryptFinalResponse, error) {
	m.capture(req)
	return &messages.EncryptFinalResponse{}, nil
}

func (m *mockStreamingServer) DecryptInit(_ context.Context, req *messages.DecryptInitRequest) (*messages.DecryptInitResponse, error) {
	m.capture(req)
	return &messages.DecryptInitResponse{}, nil
}

func (m *mockStreamingServer) DecryptUpdate(_ context.Context, req *messages.DecryptUpdateRequest) (*messages.DecryptUpdateResponse, error) {
	m.capture(req)
	return &messages.DecryptUpdateResponse{}, nil
}

func (m *mockStreamingServer) DecryptFinal(_ context.Context, req *messages.DecryptFinalRequest) (*messages.DecryptFinalResponse, error) {
	m.capture(req)
	return &messages.DecryptFinalResponse{}, nil
}

func (m *mockStreamingServer) SignInit(_ context.Context, req *messages.SignInitRequest) (*messages.SignInitResponse, error) {
	m.capture(req)
	return &messages.SignInitResponse{}, nil
}

func (m *mockStreamingServer) SignUpdate(_ context.Context, req *messages.SignUpdateRequest) (*messages.SignUpdateResponse, error) {
	m.capture(req)
	return &messages.SignUpdateResponse{}, nil
}

func (m *mockStreamingServer) SignFinal(_ context.Context, req *messages.SignFinalRequest) (*messages.SignFinalResponse, error) {
	m.capture(req)
	return &messages.SignFinalResponse{}, nil
}

func (m *mockStreamingServer) VerifyInit(_ context.Context, req *messages.VerifyInitRequest) (*messages.VerifyInitResponse, error) {
	m.capture(req)
	return &messages.VerifyInitResponse{}, nil
}

func (m *mockStreamingServer) VerifyUpdate(_ context.Context, req *messages.VerifyUpdateRequest) (*messages.VerifyUpdateResponse, error) {
	m.capture(req)
	return &messages.VerifyUpdateResponse{}, nil
}

func (m *mockStreamingServer) VerifyFinal(_ context.Context, req *messages.VerifyFinalRequest) (*messages.VerifyFinalResponse, error) {
	m.capture(req)
	return &messages.VerifyFinalResponse{Valid: true}, nil
}

func (m *mockStreamingServer) GenerateMACInit(_ context.Context, req *messages.GenerateMACInitRequest) (*messages.GenerateMACInitResponse, error) {
	m.capture(req)
	return &messages.GenerateMACInitResponse{}, nil
}

func (m *mockStreamingServer) GenerateMACUpdate(_ context.Context, req *messages.GenerateMACUpdateRequest) (*messages.GenerateMACUpdateResponse, error) {
	m.capture(req)
	return &messages.GenerateMACUpdateResponse{}, nil
}

func (m *mockStreamingServer) GenerateMACFinal(_ context.Context, req *messages.GenerateMACFinalRequest) (*messages.GenerateMACFinalResponse, error) {
	m.capture(req)
	return &messages.GenerateMACFinalResponse{}, nil
}

func (m *mockStreamingServer) VerifyMACInit(_ context.Context, req *messages.VerifyMACInitRequest) (*messages.VerifyMACInitResponse, error) {
	m.capture(req)
	return &messages.VerifyMACInitResponse{}, nil
}

func (m *mockStreamingServer) VerifyMACUpdate(_ context.Context, req *messages.VerifyMACUpdateRequest) (*messages.VerifyMACUpdateResponse, error) {
	m.capture(req)
	return &messages.VerifyMACUpdateResponse{}, nil
}

func (m *mockStreamingServer) VerifyMACFinal(_ context.Context, req *messages.VerifyMACFinalRequest) (*messages.VerifyMACFinalResponse, error) {
	m.capture(req)
	return &messages.VerifyMACFinalResponse{}, nil
}

func (m *mockStreamingServer) DigestInit(_ context.Context, req *messages.DigestInitRequest) (*messages.DigestInitResponse, error) {
	m.capture(req)
	return &messages.DigestInitResponse{}, nil
}

func (m *mockStreamingServer) DigestUpdate(_ context.Context, req *messages.DigestUpdateRequest) (*messages.DigestUpdateResponse, error) {
	m.capture(req)
	return &messages.DigestUpdateResponse{}, nil
}

func (m *mockStreamingServer) DigestKey(_ context.Context, req *messages.DigestKeyRequest) (*messages.DigestKeyResponse, error) {
	m.capture(req)
	return &messages.DigestKeyResponse{}, nil
}

func (m *mockStreamingServer) DigestFinal(_ context.Context, req *messages.DigestFinalRequest) (*messages.DigestFinalResponse, error) {
	m.capture(req)
	return &messages.DigestFinalResponse{}, nil
}

func (m *mockStreamingServer) XofInit(_ context.Context, req *messages.XofInitRequest) (*messages.XofInitResponse, error) {
	m.capture(req)
	return &messages.XofInitResponse{}, nil
}

func (m *mockStreamingServer) XofUpdate(_ context.Context, req *messages.XofUpdateRequest) (*messages.XofUpdateResponse, error) {
	m.capture(req)
	return &messages.XofUpdateResponse{}, nil
}

func (m *mockStreamingServer) XofFinal(_ context.Context, req *messages.XofFinalRequest) (*messages.XofFinalResponse, error) {
	m.capture(req)
	return &messages.XofFinalResponse{}, nil
}

func (m *mockStreamingServer) EncryptMessageInit(_ context.Context, req *messages.EncryptMessageInitRequest) (*messages.EncryptMessageInitResponse, error) {
	m.capture(req)
	return &messages.EncryptMessageInitResponse{}, nil
}

func (m *mockStreamingServer) EncryptMessage(_ context.Context, req *messages.EncryptMessageRequest) (*messages.EncryptMessageResponse, error) {
	m.capture(req)
	return &messages.EncryptMessageResponse{}, nil
}

func (m *mockStreamingServer) EncryptMessageBegin(_ context.Context, req *messages.EncryptMessageBeginRequest) (*messages.EncryptMessageBeginResponse, error) {
	m.capture(req)
	return &messages.EncryptMessageBeginResponse{}, nil
}

func (m *mockStreamingServer) EncryptMessageNext(_ context.Context, req *messages.EncryptMessageNextRequest) (*messages.EncryptMessageNextResponse, error) {
	m.capture(req)
	return &messages.EncryptMessageNextResponse{}, nil
}

func (m *mockStreamingServer) EncryptMessageFinal(_ context.Context, req *messages.EncryptMessageFinalRequest) (*messages.EncryptMessageFinalResponse, error) {
	m.capture(req)
	return &messages.EncryptMessageFinalResponse{}, nil
}

func (m *mockStreamingServer) DecryptMessageInit(_ context.Context, req *messages.DecryptMessageInitRequest) (*messages.DecryptMessageInitResponse, error) {
	m.capture(req)
	return &messages.DecryptMessageInitResponse{}, nil
}

func (m *mockStreamingServer) DecryptMessage(_ context.Context, req *messages.DecryptMessageRequest) (*messages.DecryptMessageResponse, error) {
	m.capture(req)
	return &messages.DecryptMessageResponse{}, nil
}

func (m *mockStreamingServer) DecryptMessageBegin(_ context.Context, req *messages.DecryptMessageBeginRequest) (*messages.DecryptMessageBeginResponse, error) {
	m.capture(req)
	return &messages.DecryptMessageBeginResponse{}, nil
}

func (m *mockStreamingServer) DecryptMessageNext(_ context.Context, req *messages.DecryptMessageNextRequest) (*messages.DecryptMessageNextResponse, error) {
	m.capture(req)
	return &messages.DecryptMessageNextResponse{}, nil
}

func (m *mockStreamingServer) DecryptMessageFinal(_ context.Context, req *messages.DecryptMessageFinalRequest) (*messages.DecryptMessageFinalResponse, error) {
	m.capture(req)
	return &messages.DecryptMessageFinalResponse{}, nil
}

func (m *mockStreamingServer) SignMessageInit(_ context.Context, req *messages.SignMessageInitRequest) (*messages.SignMessageInitResponse, error) {
	m.capture(req)
	return &messages.SignMessageInitResponse{}, nil
}

func (m *mockStreamingServer) SignMessage(_ context.Context, req *messages.SignMessageRequest) (*messages.SignMessageResponse, error) {
	m.capture(req)
	return &messages.SignMessageResponse{}, nil
}

func (m *mockStreamingServer) SignMessageBegin(_ context.Context, req *messages.SignMessageBeginRequest) (*messages.SignMessageBeginResponse, error) {
	m.capture(req)
	return &messages.SignMessageBeginResponse{}, nil
}

func (m *mockStreamingServer) SignMessageNext(_ context.Context, req *messages.SignMessageNextRequest) (*messages.SignMessageNextResponse, error) {
	m.capture(req)
	return &messages.SignMessageNextResponse{}, nil
}

func (m *mockStreamingServer) SignMessageFinal(_ context.Context, req *messages.SignMessageFinalRequest) (*messages.SignMessageFinalResponse, error) {
	m.capture(req)
	return &messages.SignMessageFinalResponse{}, nil
}

func (m *mockStreamingServer) VerifyMessageInit(_ context.Context, req *messages.VerifyMessageInitRequest) (*messages.VerifyMessageInitResponse, error) {
	m.capture(req)
	return &messages.VerifyMessageInitResponse{}, nil
}

func (m *mockStreamingServer) VerifyMessage(_ context.Context, req *messages.VerifyMessageRequest) (*messages.VerifyMessageResponse, error) {
	m.capture(req)
	return &messages.VerifyMessageResponse{Valid: true}, nil
}

func (m *mockStreamingServer) VerifyMessageBegin(_ context.Context, req *messages.VerifyMessageBeginRequest) (*messages.VerifyMessageBeginResponse, error) {
	m.capture(req)
	return &messages.VerifyMessageBeginResponse{}, nil
}

func (m *mockStreamingServer) VerifyMessageNext(_ context.Context, req *messages.VerifyMessageNextRequest) (*messages.VerifyMessageNextResponse, error) {
	m.capture(req)
	return &messages.VerifyMessageNextResponse{}, nil
}

func (m *mockStreamingServer) VerifyMessageFinal(_ context.Context, req *messages.VerifyMessageFinalRequest) (*messages.VerifyMessageFinalResponse, error) {
	m.capture(req)
	return &messages.VerifyMessageFinalResponse{Success: true}, nil
}

func (m *mockStreamingServer) DigestEncryptUpdate(_ context.Context, req *messages.DigestEncryptUpdateRequest) (*messages.DigestEncryptUpdateResponse, error) {
	m.capture(req)
	return &messages.DigestEncryptUpdateResponse{}, nil
}

func (m *mockStreamingServer) DecryptDigestUpdate(_ context.Context, req *messages.DecryptDigestUpdateRequest) (*messages.DecryptDigestUpdateResponse, error) {
	m.capture(req)
	return &messages.DecryptDigestUpdateResponse{}, nil
}

func (m *mockStreamingServer) SignEncryptUpdate(_ context.Context, req *messages.SignEncryptUpdateRequest) (*messages.SignEncryptUpdateResponse, error) {
	m.capture(req)
	return &messages.SignEncryptUpdateResponse{}, nil
}

func (m *mockStreamingServer) DecryptVerifyUpdate(_ context.Context, req *messages.DecryptVerifyUpdateRequest) (*messages.DecryptVerifyUpdateResponse, error) {
	m.capture(req)
	return &messages.DecryptVerifyUpdateResponse{}, nil
}

func (m *mockStreamingServer) CancelOperation(_ context.Context, req *messages.CancelOperationRequest) (*messages.CancelOperationResponse, error) {
	m.capture(req)
	return &messages.CancelOperationResponse{}, nil
}

// ── Test helpers ──────────────────────────────────────────────────────────────

func startServer(t *testing.T) (*grpc.ClientConn, *mockStreamingServer) {
	t.Helper()
	mock := &mockStreamingServer{}
	gs := grpc.NewServer()
	services.RegisterStreamingCryptoServiceServer(gs, mock)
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
	svc, err := cfg.Resolve(ctx, config.ServiceStreamingCrypto)
	require.NoError(t, err)
	require.NotNil(t, svc)
	assert.True(t, svc.TLS.Insecure)
	assert.False(t, svc.Auth.Enabled)
}

// ── NewEncryptSession (EncryptInit) ───────────────────────────────────────────

func TestNewEncryptSession(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name          string
		req           *EncryptInitRequest
		wantKeyName   string
		wantParamsSet bool
	}{
		{
			name:          "with_no_params",
			req:           NewEncryptInitRequest("k1").WithNoParams(),
			wantKeyName:   "k1",
			wantParamsSet: true,
		},
		{
			name:          "with_aead_params",
			req:           NewEncryptInitRequest("k2").WithAeadParams(&types.AeadEncryptParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_xts_params",
			req:           NewEncryptInitRequest("k3").WithXtsParams(&types.XtsEncryptParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_asymmetric_params",
			req:           NewEncryptInitRequest("k4").WithAsymmetricParams(&types.AsymmetricEncryptParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_params",
			req:           NewEncryptInitRequest("k5").WithVendorParams(&types.VendorEncryptionParams{}),
			wantParamsSet: true,
		},
		{
			name: "with_user_context",
			req:  NewEncryptInitRequest("k6").WithNoParams().WithUserContext(map[string]string{"env": "test"}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess, err := client.NewEncryptSession(ctx, tt.req)
			require.NoError(t, err)
			assert.NotNil(t, sess)
			got := lastReq[*messages.EncryptInitRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── NewDecryptSession (DecryptInit) ───────────────────────────────────────────

func TestNewDecryptSession(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name          string
		req           *DecryptInitRequest
		wantKeyName   string
		wantParamsSet bool
	}{
		{
			name:          "with_no_params",
			req:           NewDecryptInitRequest("k1").WithNoParams(),
			wantKeyName:   "k1",
			wantParamsSet: true,
		},
		{
			name:          "with_aead_params",
			req:           NewDecryptInitRequest("k2").WithAeadParams(&types.AeadEncryptParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_params",
			req:           NewDecryptInitRequest("k3").WithVendorParams(&types.VendorEncryptionParams{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess, err := client.NewDecryptSession(ctx, tt.req)
			require.NoError(t, err)
			assert.NotNil(t, sess)
			got := lastReq[*messages.DecryptInitRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── NewSignSession (SignInit) ─────────────────────────────────────────────────

func TestNewSignSession(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name          string
		req           *SignInitRequest
		wantKeyName   string
		wantParamsSet bool
	}{
		{
			name:          "with_no_context",
			req:           NewSignInitRequest("k1").WithNoContext(),
			wantKeyName:   "k1",
			wantParamsSet: true,
		},
		{
			name:          "with_domain_context",
			req:           NewSignInitRequest("k2").WithDomainContext(&types.SignatureDomainContext{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_context",
			req:           NewSignInitRequest("k3").WithVendorContext(&types.VendorSignatureContext{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess, err := client.NewSignSession(ctx, tt.req)
			require.NoError(t, err)
			assert.NotNil(t, sess)
			got := lastReq[*messages.SignInitRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── NewVerifySession (VerifyInit) ─────────────────────────────────────────────

func TestNewVerifySession(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name          string
		req           *VerifyInitRequest
		wantParamsSet bool
	}{
		{
			name:          "with_no_context",
			req:           NewVerifyInitRequest("k1").WithNoContext(),
			wantParamsSet: true,
		},
		{
			name:          "with_domain_context",
			req:           NewVerifyInitRequest("k2").WithDomainContext(&types.SignatureDomainContext{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_context",
			req:           NewVerifyInitRequest("k3").WithVendorContext(&types.VendorSignatureContext{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess, err := client.NewVerifySession(ctx, tt.req)
			require.NoError(t, err)
			assert.NotNil(t, sess)
			got := lastReq[*messages.VerifyInitRequest](mock)
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── NewDigestSession (DigestInit) ─────────────────────────────────────────────

func TestNewDigestSession(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name             string
		req              *DigestInitRequest
		wantOpID         string
		wantTemplateID   string
		wantScopeSpecSet bool
		wantPolicyName   string
	}{
		{
			name:           "with_template_id",
			req:            NewDigestInitRequest().WithTemplateID("sha256"),
			wantTemplateID: "sha256",
		},
		{
			name:             "with_scope_spec",
			req:              NewDigestInitRequest().WithScopeSpec(&types.ScopeSpecification{}),
			wantScopeSpecSet: true,
		},
		{
			name:           "with_policy_name",
			req:            NewDigestInitRequest().WithTemplateID("sha512").WithPolicyName("pol-1"),
			wantPolicyName: "pol-1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess, err := client.NewDigestSession(ctx, tt.req)
			require.NoError(t, err)
			assert.NotNil(t, sess)
			got := lastReq[*messages.DigestInitRequest](mock)
			if tt.wantTemplateID != "" {
				assert.NotNil(t, got.TemplateId)
				assert.Equal(t, tt.wantTemplateID, *got.TemplateId)
			}
			if tt.wantScopeSpecSet {
				assert.NotNil(t, got.ScopeSpec)
			}
			assert.Equal(t, tt.wantPolicyName, got.PolicyName)
		})
	}
}

// ── NewXofSession (XofInit) ───────────────────────────────────────────────────

func TestNewXofSession(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name             string
		req              *XofInitRequest
		wantOutputLen    uint32
		wantTemplateID   string
		wantScopeSpecSet bool
	}{
		{
			name:           "with_template_id",
			req:            NewXofInitRequest(32).WithTemplateID("shake256"),
			wantOutputLen:  32,
			wantTemplateID: "shake256",
		},
		{
			name:             "with_scope_spec",
			req:              NewXofInitRequest(64).WithScopeSpec(&types.ScopeSpecification{}),
			wantOutputLen:    64,
			wantScopeSpecSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess, err := client.NewXofSession(ctx, tt.req)
			require.NoError(t, err)
			assert.NotNil(t, sess)
			got := lastReq[*messages.XofInitRequest](mock)
			assert.Equal(t, tt.wantOutputLen, got.OutputLengthBytes)
			if tt.wantTemplateID != "" {
				assert.NotNil(t, got.TemplateId)
				assert.Equal(t, tt.wantTemplateID, *got.TemplateId)
			}
			if tt.wantScopeSpecSet {
				assert.NotNil(t, got.ScopeSpec)
			}
		})
	}
}

// ── NewEncryptMessageSession ──────────────────────────────────────────────────

func TestNewEncryptMessageSession(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name          string
		req           *EncryptMessageInitRequest
		wantKeyName   string
		wantParamsSet bool
	}{
		{
			name:          "with_no_params",
			req:           NewEncryptMessageInitRequest("k1").WithNoParams(),
			wantKeyName:   "k1",
			wantParamsSet: true,
		},
		{
			name:          "with_aead_params",
			req:           NewEncryptMessageInitRequest("k2").WithAeadParams(&types.AeadEncryptParams{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_params",
			req:           NewEncryptMessageInitRequest("k3").WithVendorParams(&types.VendorEncryptionParams{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess, err := client.NewEncryptMessageSession(ctx, tt.req)
			require.NoError(t, err)
			assert.NotNil(t, sess)
			got := lastReq[*messages.EncryptMessageInitRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── NewDecryptMessageSession ──────────────────────────────────────────────────

func TestNewDecryptMessageSession(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name          string
		req           *DecryptMessageInitRequest
		wantKeyName   string
		wantParamsSet bool
	}{
		{
			name:          "with_no_params",
			req:           NewDecryptMessageInitRequest("k1").WithNoParams(),
			wantKeyName:   "k1",
			wantParamsSet: true,
		},
		{
			name:          "with_aead_params",
			req:           NewDecryptMessageInitRequest("k2").WithAeadParams(&types.AeadEncryptParams{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess, err := client.NewDecryptMessageSession(ctx, tt.req)
			require.NoError(t, err)
			assert.NotNil(t, sess)
			got := lastReq[*messages.DecryptMessageInitRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── NewSignMessageSession ─────────────────────────────────────────────────────

func TestNewSignMessageSession(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name          string
		req           *SignMessageInitRequest
		wantKeyName   string
		wantParamsSet bool
	}{
		{
			name:          "with_no_context",
			req:           NewSignMessageInitRequest("k1").WithNoContext(),
			wantKeyName:   "k1",
			wantParamsSet: true,
		},
		{
			name:          "with_domain_context",
			req:           NewSignMessageInitRequest("k2").WithDomainContext(&types.SignatureDomainContext{}),
			wantParamsSet: true,
		},
		{
			name:          "with_vendor_context",
			req:           NewSignMessageInitRequest("k3").WithVendorContext(&types.VendorSignatureContext{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess, err := client.NewSignMessageSession(ctx, tt.req)
			require.NoError(t, err)
			assert.NotNil(t, sess)
			got := lastReq[*messages.SignMessageInitRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── NewVerifyMessageSession ───────────────────────────────────────────────────

func TestNewVerifyMessageSession(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name          string
		req           *VerifyMessageInitRequest
		wantParamsSet bool
	}{
		{
			name:          "with_no_context",
			req:           NewVerifyMessageInitRequest("k1").WithNoContext(),
			wantParamsSet: true,
		},
		{
			name:          "with_domain_context",
			req:           NewVerifyMessageInitRequest("k2").WithDomainContext(&types.SignatureDomainContext{}),
			wantParamsSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess, err := client.NewVerifyMessageSession(ctx, tt.req)
			require.NoError(t, err)
			assert.NotNil(t, sess)
			got := lastReq[*messages.VerifyMessageInitRequest](mock)
			if tt.wantParamsSet {
				assert.NotNil(t, got.ScopeParams)
			}
		})
	}
}

// ── Single-shot passthrough ───────────────────────────────────────────────────

func TestEncryptMessage(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name        string
		req         *EncryptMessageRequest
		wantKeyName string
		wantAdSet   bool
	}{
		{
			name:        "required_only",
			req:         NewEncryptMessageRequest("k1", []byte("plaintext")),
			wantKeyName: "k1",
		},
		{
			name:      "with_associated_data",
			req:       NewEncryptMessageRequest("k2", []byte("plaintext")).WithAssociatedData([]byte("ad")),
			wantAdSet: true,
		},
		{
			name: "with_user_context",
			req:  NewEncryptMessageRequest("k3", []byte("plaintext")).WithUserContext(map[string]string{"app": "test"}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.EncryptMessage(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.EncryptMessageRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantAdSet {
				assert.NotEmpty(t, got.AssociatedData)
			}
		})
	}
}

func TestDecryptMessage(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name        string
		req         *DecryptMessageRequest
		wantKeyName string
		wantAdSet   bool
	}{
		{
			name:        "required_only",
			req:         NewDecryptMessageRequest("k1", []byte("ciphertext")),
			wantKeyName: "k1",
		},
		{
			name:      "with_associated_data",
			req:       NewDecryptMessageRequest("k2", []byte("ciphertext")).WithAssociatedData([]byte("ad")),
			wantAdSet: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.DecryptMessage(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.DecryptMessageRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantAdSet {
				assert.NotEmpty(t, got.AssociatedData)
			}
		})
	}
}

func TestSignMessage(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name        string
		req         *SignMessageRequest
		wantKeyName string
	}{
		{
			name:        "required_only",
			req:         NewSignMessageRequest("k1", []byte("message")),
			wantKeyName: "k1",
		},
		{
			name: "with_user_context",
			req:  NewSignMessageRequest("k2", []byte("message")).WithUserContext(map[string]string{"app": "test"}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.SignMessage(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.SignMessageRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
		})
	}
}

func TestVerifyMessage(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name        string
		req         *VerifyMessageRequest
		wantKeyName string
	}{
		{
			name:        "required_only",
			req:         NewVerifyMessageRequest("k1", []byte("message"), []byte("signature")),
			wantKeyName: "k1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.VerifyMessage(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.VerifyMessageRequest](mock)
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
		})
	}
}

// ── Hybrid streaming operations ───────────────────────────────────────────────

func TestDigestEncryptUpdate(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	req := NewDigestEncryptUpdateRequest("digest-op-1", "encrypt-op-1", []byte("chunk"))
	_, err := client.DigestEncryptUpdate(ctx, req)
	require.NoError(t, err)
	got := lastReq[*messages.DigestEncryptUpdateRequest](mock)
	assert.Equal(t, "digest-op-1", got.DigestOperationId)
	assert.Equal(t, "encrypt-op-1", got.EncryptOperationId)
	assert.Equal(t, []byte("chunk"), got.PlaintextChunk)
}

func TestDecryptDigestUpdate(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	req := NewDecryptDigestUpdateRequest("decrypt-op-1", "digest-op-1", []byte("chunk"))
	_, err := client.DecryptDigestUpdate(ctx, req)
	require.NoError(t, err)
	got := lastReq[*messages.DecryptDigestUpdateRequest](mock)
	assert.Equal(t, "decrypt-op-1", got.DecryptOperationId)
	assert.Equal(t, "digest-op-1", got.DigestOperationId)
	assert.Equal(t, []byte("chunk"), got.CiphertextChunk)
}

func TestSignEncryptUpdate(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	req := NewSignEncryptUpdateRequest("sign-op-1", "encrypt-op-1", []byte("chunk"))
	_, err := client.SignEncryptUpdate(ctx, req)
	require.NoError(t, err)
	got := lastReq[*messages.SignEncryptUpdateRequest](mock)
	assert.Equal(t, "sign-op-1", got.SignOperationId)
	assert.Equal(t, "encrypt-op-1", got.EncryptOperationId)
}

func TestDecryptVerifyUpdate(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	req := NewDecryptVerifyUpdateRequest("decrypt-op-1", "verify-op-1", []byte("chunk"))
	_, err := client.DecryptVerifyUpdate(ctx, req)
	require.NoError(t, err)
	got := lastReq[*messages.DecryptVerifyUpdateRequest](mock)
	assert.Equal(t, "decrypt-op-1", got.DecryptOperationId)
	assert.Equal(t, "verify-op-1", got.VerifyOperationId)
}
