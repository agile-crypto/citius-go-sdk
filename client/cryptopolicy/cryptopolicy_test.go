package cryptopolicy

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
	results := make([]*messages.EvaluatePolicyResponse, len(req.Evaluations))
	for i := range req.Evaluations {
		// mock evaluations res so that the server returns one evaluation per request
		results[i] = &messages.EvaluatePolicyResponse{Allowed: true}
	}
	return &messages.BatchEvaluatePolicyResponse{Results: results}, nil
}

func (m *mockCryptoPolicyServer) ListAllowedAlgorithms(_ context.Context, req *messages.ListAllowedAlgorithmsRequest) (*messages.ListAllowedAlgorithmsResponse, error) {
	m.capture(req)
	return &messages.ListAllowedAlgorithmsResponse{}, nil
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
	t.Cleanup(func() { _ = conn.Close() })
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
	client := newClient(conn)
	ctx := context.Background()

	tests := []struct {
		name       string
		policyName string
		policyDoc  string
		err        bool
	}{
		{
			name:       "standard",
			policyName: "my-policy",
			policyDoc:  `{"allow":[]}`,
		},
		{
			name:       "empty_document",
			policyName: "empty",
			policyDoc:  "",
			err:        true,
		},
		{
			name:       "empty_name",
			policyName: "",
			policyDoc:  `{"allow":[]}`,
			err:        true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, msg, err := client.CreatePolicy(ctx, tt.policyName, tt.policyDoc)
			if !tt.err {
				require.NoError(t, err)
				require.True(t, ok)
				require.Empty(t, msg)
				got := lastReq[*messages.CreateCryptoPolicyRequest](mock)
				assert.Equal(t, tt.policyName, got.Name)
				assert.Equal(t, tt.policyDoc, got.PolicyDocument)
			} else {
				require.Error(t, err)
				require.False(t, ok)
			}
		})
	}
}

// ── ReadCryptoPolicy ──────────────────────────────────────────────────────────

func TestReadCryptoPolicy(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	tests := []struct {
		name       string
		policyName string
	}{
		{name: "by_name", policyName: "pol-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.ReadPolicy(ctx, tt.policyName)
			require.NoError(t, err)
			got := lastReq[*messages.ReadCryptoPolicyRequest](mock)
			assert.Equal(t, tt.policyName, got.Name)
		})
	}
}

// ── UpdateCryptoPolicy ────────────────────────────────────────────────────────

func TestUpdateCryptoPolicy(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	tests := []struct {
		name       string
		policyName string
		newDoc     string
	}{
		{
			name:       "update_document",
			policyName: "pol-1",
			newDoc:     `{"deny":[]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := client.UpdatePolicy(ctx, tt.policyName, tt.newDoc)
			require.NoError(t, err)
			got := lastReq[*messages.UpdateCryptoPolicyRequest](mock)
			assert.Equal(t, tt.policyName, got.Name)
			assert.Equal(t, tt.newDoc, got.PolicyDocument)
		})
	}
}

// ── DeleteCryptoPolicy ────────────────────────────────────────────────────────

func TestDeleteCryptoPolicy(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	tests := []struct {
		name     string
		wantName string
	}{
		{name: "delete_by_name", wantName: "pol-x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.DeletePolicy(ctx, tt.wantName)
			require.NoError(t, err)
			got := lastReq[*messages.DeleteCryptoPolicyRequest](mock)
			assert.Equal(t, tt.wantName, got.Name)
		})
	}
}

// ── ListCryptoPolicies ────────────────────────────────────────────────────────

func TestListCryptoPolicies(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	tests := []struct {
		name           string
		wantNamePrefix string
		wantPageSize   int32
		wantPageToken  string
	}{
		{
			name:         "no_filters",
			wantPageSize: 0,
		},
		{
			name:           "with_name_prefix",
			wantNamePrefix: "prod-",
		},
		{
			name:         "with_page_size",
			wantPageSize: 50,
		},
		{
			name:          "with_page_token",
			wantPageToken: "tok123",
		},
		{
			name:           "all_options",
			wantNamePrefix: "dev-",
			wantPageSize:   10,
			wantPageToken:  "pg2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.ListPolicies(ctx, WithNamePrefix(tt.wantNamePrefix), WithPageSize(tt.wantPageSize), WithPageToken(tt.wantPageToken))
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
	client := newClient(conn)
	ctx := context.Background()

	tests := []struct {
		name           string
		req            *EvaluatePolicyRequest
		wantPolicyName string
		wantOperation  types.CryptoOperation
		wantKeyName    string
		wantTemplateID string
		wantProviderID string
		wantErr        bool
	}{
		{
			name:           "missing_required_key_name_or_template_provider",
			req:            NewEvaluatePolicyRequest("pol-1", types.CryptoOperation_CRYPTO_OPERATION_ENCRYPT),
			wantPolicyName: "pol-1",
			wantOperation:  types.CryptoOperation_CRYPTO_OPERATION_ENCRYPT,
			wantErr:        true,
		},
		{
			name:           "with_key_name",
			req:            NewEvaluatePolicyRequest("pol-1", types.CryptoOperation_CRYPTO_OPERATION_SIGN).WithKeyName("my-key"),
			wantPolicyName: "pol-1",
			wantOperation:  types.CryptoOperation_CRYPTO_OPERATION_SIGN,
			wantKeyName:    "my-key",
		},
		{
			name: "with_template_id_and_provider_id",
			req: NewEvaluatePolicyRequest("pol-2", types.CryptoOperation_CRYPTO_OPERATION_DECRYPT).
				WithTemplateID("aes-256-gcm").
				WithProviderID("hsm-1"),
			wantOperation:  types.CryptoOperation_CRYPTO_OPERATION_DECRYPT,
			wantPolicyName: "pol-2",
			wantTemplateID: "aes-256-gcm",
			wantProviderID: "hsm-1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.EvaluatePolicy(ctx, tt.req)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			got := lastReq[*messages.EvaluatePolicyRequest](mock)
			if !tt.wantErr {
				assert.Equal(t, tt.wantPolicyName, got.PolicyName)
				assert.Equal(t, tt.wantOperation, got.Operation)
				assert.Equal(t, tt.wantKeyName, got.KeyName)
				assert.Equal(t, tt.wantTemplateID, got.TemplateId)
				assert.Equal(t, tt.wantProviderID, got.ProviderId)
			}
		})
	}
}

// ── BatchEvaluatePolicy ───────────────────────────────────────────────────────

func TestBatchEvaluatePolicy(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	tests := []struct {
		name          string
		reqs          []*EvaluatePolicyRequest
		wantEvalCount int
	}{
		{
			name: "single_evaluation",
			reqs: []*EvaluatePolicyRequest{
				NewEvaluatePolicyRequest("pol-1", types.CryptoOperation_CRYPTO_OPERATION_ENCRYPT).WithKeyName("key-1"),
			},
			wantEvalCount: 1,
		},
		{
			name: "multiple_evaluations",
			reqs: []*EvaluatePolicyRequest{
				NewEvaluatePolicyRequest("pol-1", types.CryptoOperation_CRYPTO_OPERATION_ENCRYPT).WithKeyName("key-1"),
				NewEvaluatePolicyRequest("pol-2", types.CryptoOperation_CRYPTO_OPERATION_SIGN).WithKeyName("key-2"),
				NewEvaluatePolicyRequest("pol-3", types.CryptoOperation_CRYPTO_OPERATION_DECRYPT).WithKeyName("key-3"),
			},
			wantEvalCount: 3,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.BatchEvaluatePolicy(ctx, tt.reqs)
			require.NoError(t, err)
			got := lastReq[*messages.BatchEvaluatePolicyRequest](mock)
			assert.Len(t, got.Evaluations, tt.wantEvalCount)
			for i, evalReq := range got.Evaluations {
				require.Equal(t, tt.reqs[i].policyName, evalReq.PolicyName)
				require.Equal(t, tt.reqs[i].operation, evalReq.Operation)
				require.Equal(t, tt.reqs[i].keyName, evalReq.KeyName)
				require.Equal(t, tt.reqs[i].templateID, evalReq.TemplateId)
				require.Equal(t, tt.reqs[i].providerID, evalReq.ProviderId)
			}
		})
	}
}
