package cryptopolicy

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

// ── Mock server ───────────────────────────────────────────────────────────────

type mockCryptoPolicyServer struct {
	services.UnsafeCryptoPolicyServiceServer
	mu   sync.Mutex
	reqs []any
}

var _ services.CryptoPolicyServiceServer = (*mockCryptoPolicyServer)(nil)

func (m *mockCryptoPolicyServer) capture(req any) {
	m.mu.Lock()
	m.reqs = append(m.reqs, req)
	m.mu.Unlock()
}

func lastReq[T any](m *mockCryptoPolicyServer) T {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reqs[len(m.reqs)-1].(T)
}

func (m *mockCryptoPolicyServer) CreateCryptoPolicy(_ context.Context, req *messages.CreateCryptoPolicyRequest) (*messages.CreateCryptoPolicyResponse, error) {
	m.capture(req)
	return &messages.CreateCryptoPolicyResponse{Success: true}, nil
}

func (m *mockCryptoPolicyServer) ReadCryptoPolicy(_ context.Context, req *messages.ReadCryptoPolicyRequest) (*messages.ReadCryptoPolicyResponse, error) {
	m.capture(req)
	return &messages.ReadCryptoPolicyResponse{}, nil
}

func (m *mockCryptoPolicyServer) UpdateCryptoPolicy(_ context.Context, req *messages.UpdateCryptoPolicyRequest) (*messages.UpdateCryptoPolicyResponse, error) {
	m.capture(req)
	return &messages.UpdateCryptoPolicyResponse{Success: true}, nil
}

func (m *mockCryptoPolicyServer) DeleteCryptoPolicy(_ context.Context, req *messages.DeleteCryptoPolicyRequest) (*messages.DeleteCryptoPolicyResponse, error) {
	m.capture(req)
	return &messages.DeleteCryptoPolicyResponse{Success: true}, nil
}

func (m *mockCryptoPolicyServer) ListCryptoPolicies(_ context.Context, req *messages.ListCryptoPoliciesRequest) (*messages.ListCryptoPoliciesResponse, error) {
	m.capture(req)
	return &messages.ListCryptoPoliciesResponse{}, nil
}

func (m *mockCryptoPolicyServer) EvaluatePolicy(_ context.Context, req *messages.EvaluatePolicyRequest) (*messages.EvaluatePolicyResponse, error) {
	m.capture(req)
	return &messages.EvaluatePolicyResponse{Allowed: true}, nil
}

func (m *mockCryptoPolicyServer) BatchEvaluatePolicy(_ context.Context, req *messages.BatchEvaluatePolicyRequest) (*messages.BatchEvaluatePolicyResponse, error) {
	m.capture(req)
	return &messages.BatchEvaluatePolicyResponse{}, nil
}

// ── Test helpers ──────────────────────────────────────────────────────────────

func startServer(t *testing.T) (*grpc.ClientConn, *mockCryptoPolicyServer) {
	t.Helper()
	mock := &mockCryptoPolicyServer{}
	gs := grpc.NewServer()
	services.RegisterCryptoPolicyServiceServer(gs, mock)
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
	svc, err := cfg.Resolve(ctx, config.ServiceCryptoPolicy)
	require.NoError(t, err)
	require.NotNil(t, svc)
	assert.True(t, svc.TLS.Insecure)
	assert.False(t, svc.Auth.Enabled)
}

// ── CreateCryptoPolicy ────────────────────────────────────────────────────────

func TestCreateCryptoPolicy(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name         string
		req          *CreateCryptoPolicyRequest
		wantName     string
		wantDocument string
	}{
		{
			name:         "basic",
			req:          NewCreateCryptoPolicyRequest("my-policy", `{"allow":[]}`),
			wantName:     "my-policy",
			wantDocument: `{"allow":[]}`,
		},
		{
			name:         "empty_document",
			req:          NewCreateCryptoPolicyRequest("empty", ""),
			wantName:     "empty",
			wantDocument: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.CreateCryptoPolicy(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.CreateCryptoPolicyRequest](mock)
			assert.Equal(t, tt.wantName, got.Name)
			assert.Equal(t, tt.wantDocument, got.PolicyDocument)
		})
	}
}

// ── ReadCryptoPolicy ──────────────────────────────────────────────────────────

func TestReadCryptoPolicy(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name     string
		req      *ReadCryptoPolicyRequest
		wantName string
	}{
		{name: "by_name", req: NewReadCryptoPolicyRequest("pol-1"), wantName: "pol-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.ReadCryptoPolicy(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.ReadCryptoPolicyRequest](mock)
			assert.Equal(t, tt.wantName, got.Name)
		})
	}
}

// ── UpdateCryptoPolicy ────────────────────────────────────────────────────────

func TestUpdateCryptoPolicy(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name         string
		req          *UpdateCryptoPolicyRequest
		wantName     string
		wantDocument string
	}{
		{
			name:         "update_document",
			req:          NewUpdateCryptoPolicyRequest("pol-1", `{"deny":[]}`),
			wantName:     "pol-1",
			wantDocument: `{"deny":[]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.UpdateCryptoPolicy(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.UpdateCryptoPolicyRequest](mock)
			assert.Equal(t, tt.wantName, got.Name)
			assert.Equal(t, tt.wantDocument, got.PolicyDocument)
		})
	}
}

// ── DeleteCryptoPolicy ────────────────────────────────────────────────────────

func TestDeleteCryptoPolicy(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name     string
		req      *DeleteCryptoPolicyRequest
		wantName string
	}{
		{name: "delete_by_name", req: NewDeleteCryptoPolicyRequest("pol-x"), wantName: "pol-x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.DeleteCryptoPolicy(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.DeleteCryptoPolicyRequest](mock)
			assert.Equal(t, tt.wantName, got.Name)
		})
	}
}

// ── ListCryptoPolicies ────────────────────────────────────────────────────────

func TestListCryptoPolicies(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name           string
		req            *ListCryptoPoliciesRequest
		wantNamePrefix string
		wantPageSize   int32
		wantPageToken  string
	}{
		{
			name:         "no_filters",
			req:          NewListCryptoPoliciesRequest(),
			wantPageSize: 0,
		},
		{
			name:           "with_name_prefix",
			req:            NewListCryptoPoliciesRequest().WithNamePrefix("prod-"),
			wantNamePrefix: "prod-",
		},
		{
			name:         "with_page_size",
			req:          NewListCryptoPoliciesRequest().WithPageSize(50),
			wantPageSize: 50,
		},
		{
			name:          "with_page_token",
			req:           NewListCryptoPoliciesRequest().WithPageToken("tok123"),
			wantPageToken: "tok123",
		},
		{
			name:           "all_options",
			req:            NewListCryptoPoliciesRequest().WithNamePrefix("dev-").WithPageSize(10).WithPageToken("pg2"),
			wantNamePrefix: "dev-",
			wantPageSize:   10,
			wantPageToken:  "pg2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.ListCryptoPolicies(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.ListCryptoPoliciesRequest](mock)
			assert.Equal(t, tt.wantNamePrefix, got.NamePrefix)
			assert.Equal(t, tt.wantPageSize, got.PageSize)
			assert.Equal(t, tt.wantPageToken, got.PageToken)
		})
	}
}

// ── EvaluatePolicy ────────────────────────────────────────────────────────────

func TestEvaluatePolicy(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	scope := &types.ScopeSpecification{}

	tests := []struct {
		name           string
		req            *EvaluatePolicyRequest
		wantPolicyName string
		wantOperation  types.CryptoOperation
		wantKeyName    string
		wantTemplateId string
		wantProviderId string
		wantScopeSet   bool
		wantPropsLen   int
	}{
		{
			name:           "required_only",
			req:            NewEvaluatePolicyRequest("pol-1", types.CryptoOperation_CRYPTO_OPERATION_ENCRYPT),
			wantPolicyName: "pol-1",
			wantOperation:  types.CryptoOperation_CRYPTO_OPERATION_ENCRYPT,
		},
		{
			name:           "with_key_name",
			req:            NewEvaluatePolicyRequest("pol-1", types.CryptoOperation_CRYPTO_OPERATION_SIGN).WithKeyName("my-key"),
			wantPolicyName: "pol-1",
			wantOperation:  types.CryptoOperation_CRYPTO_OPERATION_SIGN,
			wantKeyName:    "my-key",
		},
		{
			name:           "with_template_id",
			req:            NewEvaluatePolicyRequest("pol-2", types.CryptoOperation_CRYPTO_OPERATION_DECRYPT).WithTemplateId("aes-256-gcm"),
			wantPolicyName: "pol-2",
			wantTemplateId: "aes-256-gcm",
		},
		{
			name:         "with_scope_spec",
			req:          NewEvaluatePolicyRequest("pol-3", types.CryptoOperation_CRYPTO_OPERATION_ENCRYPT).WithScopeSpec(scope),
			wantScopeSet: true,
		},
		{
			name:           "with_provider_id",
			req:            NewEvaluatePolicyRequest("pol-4", types.CryptoOperation_CRYPTO_OPERATION_ENCRYPT).WithProviderId("hsm-1"),
			wantProviderId: "hsm-1",
		},
		{
			name:         "with_properties",
			req:          NewEvaluatePolicyRequest("pol-5", types.CryptoOperation_CRYPTO_OPERATION_ENCRYPT).WithProperties(map[string]string{"level": "3"}),
			wantPropsLen: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.EvaluatePolicy(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.EvaluatePolicyRequest](mock)
			if tt.wantPolicyName != "" {
				assert.Equal(t, tt.wantPolicyName, got.PolicyName)
			}
			if tt.wantOperation != 0 {
				assert.Equal(t, tt.wantOperation, got.Operation)
			}
			if tt.wantKeyName != "" {
				assert.Equal(t, tt.wantKeyName, got.KeyName)
			}
			if tt.wantTemplateId != "" {
				assert.Equal(t, tt.wantTemplateId, got.TemplateId)
			}
			if tt.wantProviderId != "" {
				assert.Equal(t, tt.wantProviderId, got.ProviderId)
			}
			if tt.wantScopeSet {
				assert.NotNil(t, got.ScopeSpec)
			}
			assert.Len(t, got.Properties, tt.wantPropsLen)
		})
	}
}

// ── BatchEvaluatePolicy ───────────────────────────────────────────────────────

func TestBatchEvaluatePolicy(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name          string
		req           *BatchEvaluatePolicyRequest
		wantEvalCount int
	}{
		{
			name: "single_evaluation",
			req: NewBatchEvaluatePolicyRequest(
				NewEvaluatePolicyRequest("pol-1", types.CryptoOperation_CRYPTO_OPERATION_ENCRYPT),
			),
			wantEvalCount: 1,
		},
		{
			name: "multiple_evaluations",
			req: NewBatchEvaluatePolicyRequest(
				NewEvaluatePolicyRequest("pol-1", types.CryptoOperation_CRYPTO_OPERATION_ENCRYPT),
				NewEvaluatePolicyRequest("pol-2", types.CryptoOperation_CRYPTO_OPERATION_SIGN),
				NewEvaluatePolicyRequest("pol-3", types.CryptoOperation_CRYPTO_OPERATION_DECRYPT),
			),
			wantEvalCount: 3,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.BatchEvaluatePolicy(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.BatchEvaluatePolicyRequest](mock)
			assert.Len(t, got.Evaluations, tt.wantEvalCount)
		})
	}
}
