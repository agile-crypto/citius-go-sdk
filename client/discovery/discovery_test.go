package discovery

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/agile-crypto/citius-api-go/gen/go/services"
	"github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-go-sdk/client/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// ── Mock server ───────────────────────────────────────────────────────────────

type mockDiscoveryServer struct {
	services.UnsafeAlgorithmDiscoveryServiceServer
	mu   sync.Mutex
	reqs []any
}

var _ services.AlgorithmDiscoveryServiceServer = (*mockDiscoveryServer)(nil)

func (m *mockDiscoveryServer) capture(req any) {
	m.mu.Lock()
	m.reqs = append(m.reqs, req)
	m.mu.Unlock()
}

func lastReq[T any](m *mockDiscoveryServer) T {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reqs[len(m.reqs)-1].(T)
}

func (m *mockDiscoveryServer) ListTemplates(_ context.Context, req *services.ListTemplatesRequest) (*services.ListTemplatesResponse, error) {
	m.capture(req)
	return &services.ListTemplatesResponse{}, nil
}

func (m *mockDiscoveryServer) GetTemplate(_ context.Context, req *services.GetTemplateRequest) (*services.GetTemplateResponse, error) {
	m.capture(req)
	return &services.GetTemplateResponse{}, nil
}

func (m *mockDiscoveryServer) ListScopes(_ context.Context, req *services.ListScopesRequest) (*services.ListScopesResponse, error) {
	m.capture(req)
	return &services.ListScopesResponse{}, nil
}

// ── Test helpers ──────────────────────────────────────────────────────────────

func startServer(t *testing.T) (*grpc.ClientConn, *mockDiscoveryServer) {
	t.Helper()
	mock := &mockDiscoveryServer{}
	gs := grpc.NewServer()
	services.RegisterAlgorithmDiscoveryServiceServer(gs, mock)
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
	svc, err := cfg.Resolve(ctx, config.ServiceDiscovery)
	require.NoError(t, err)
	require.NotNil(t, svc)
	assert.True(t, svc.TLS.Insecure)
	assert.False(t, svc.Auth.Enabled)
}

// ── ListTemplates ─────────────────────────────────────────────────────────────

func TestListTemplates(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name                   string
		req                    *ListTemplatesRequest
		wantScopeSpecSet       bool
		wantAllowedStatusesLen int
		wantRequiredStdsLen    int
		wantPageSize           int32
		wantPageToken          string
	}{
		{
			name: "no_filters",
			req:  NewListTemplatesRequest(),
		},
		{
			name:             "with_scope_spec",
			req:              NewListTemplatesRequest().WithScopeSpec(&types.ScopeSpecification{}),
			wantScopeSpecSet: true,
		},
		{
			name:                   "with_allowed_statuses",
			req:                    NewListTemplatesRequest().WithAllowedStatuses([]types.TemplateStatus{types.TemplateStatus_TEMPLATE_STATUS_ACTIVE}),
			wantAllowedStatusesLen: 1,
		},
		{
			name:                "with_required_standards",
			req:                 NewListTemplatesRequest().WithRequiredStandards([]string{"FIPS-140-2"}),
			wantRequiredStdsLen: 1,
		},
		{
			name:         "with_page_size",
			req:          NewListTemplatesRequest().WithPageSize(10),
			wantPageSize: 10,
		},
		{
			name:          "with_page_token",
			req:           NewListTemplatesRequest().WithPageToken("tok-1"),
			wantPageToken: "tok-1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.ListTemplates(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*services.ListTemplatesRequest](mock)
			if tt.wantScopeSpecSet {
				assert.NotNil(t, got.ScopeSpec)
			}
			assert.Len(t, got.AllowedStatuses, tt.wantAllowedStatusesLen)
			assert.Len(t, got.RequiredStandards, tt.wantRequiredStdsLen)
			assert.Equal(t, tt.wantPageSize, got.PageSize)
			assert.Equal(t, tt.wantPageToken, got.PageToken)
		})
	}
}

// ── GetTemplate ───────────────────────────────────────────────────────────────

func TestGetTemplate(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name           string
		req            *GetTemplateRequest
		wantTemplateID string
	}{
		{
			name:           "by_id",
			req:            NewGetTemplateRequest("tmpl-aes-256"),
			wantTemplateID: "tmpl-aes-256",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.GetTemplate(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*services.GetTemplateRequest](mock)
			assert.Equal(t, tt.wantTemplateID, got.TemplateId)
		})
	}
}

// ── ListScopes ────────────────────────────────────────────────────────────────

func TestListScopes(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	_, err := client.ListScopes(ctx, NewListScopesRequest())
	require.NoError(t, err)
	// verify a request was received
	_ = lastReq[*services.ListScopesRequest](mock)
}
