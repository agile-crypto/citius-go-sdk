package provider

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

type mockProviderServer struct {
	services.UnsafeProviderServiceServer
	mu   sync.Mutex
	reqs []any
}

var _ services.ProviderServiceServer = (*mockProviderServer)(nil)

func (m *mockProviderServer) capture(req any) {
	m.mu.Lock()
	m.reqs = append(m.reqs, req)
	m.mu.Unlock()
}

func lastReq[T any](m *mockProviderServer) T {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reqs[len(m.reqs)-1].(T)
}

func (m *mockProviderServer) ListProviders(_ context.Context, req *services.ListProvidersRequest) (*services.ListProvidersResponse, error) {
	m.capture(req)
	return &services.ListProvidersResponse{}, nil
}

func (m *mockProviderServer) GetProvider(_ context.Context, req *services.GetProviderRequest) (*services.GetProviderResponse, error) {
	m.capture(req)
	return &services.GetProviderResponse{}, nil
}

func (m *mockProviderServer) RegisterProviderInstance(_ context.Context, req *services.RegisterProviderInstanceRequest) (*services.RegisterProviderInstanceResponse, error) {
	m.capture(req)
	return &services.RegisterProviderInstanceResponse{}, nil
}

func (m *mockProviderServer) ListProviderInstances(_ context.Context, req *services.ListProviderInstancesRequest) (*services.ListProviderInstancesResponse, error) {
	m.capture(req)
	return &services.ListProviderInstancesResponse{}, nil
}

func (m *mockProviderServer) GetProviderInstance(_ context.Context, req *services.GetProviderInstanceRequest) (*services.GetProviderInstanceResponse, error) {
	m.capture(req)
	return &services.GetProviderInstanceResponse{}, nil
}

func (m *mockProviderServer) UpdateProviderInstance(_ context.Context, req *services.UpdateProviderInstanceRequest) (*services.UpdateProviderInstanceResponse, error) {
	m.capture(req)
	return &services.UpdateProviderInstanceResponse{}, nil
}

func (m *mockProviderServer) DeleteProviderInstance(_ context.Context, req *services.DeleteProviderInstanceRequest) (*services.DeleteProviderInstanceResponse, error) {
	m.capture(req)
	return &services.DeleteProviderInstanceResponse{}, nil
}

func (m *mockProviderServer) MatchProviders(_ context.Context, req *services.MatchProvidersRequest) (*services.MatchProvidersResponse, error) {
	m.capture(req)
	return &services.MatchProvidersResponse{}, nil
}

// ── Test helpers ──────────────────────────────────────────────────────────────

func startServer(t *testing.T) (*grpc.ClientConn, *mockProviderServer) {
	t.Helper()
	mock := &mockProviderServer{}
	gs := grpc.NewServer()
	services.RegisterProviderServiceServer(gs, mock)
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
	svc, err := cfg.Resolve(ctx, config.ServiceProvider)
	require.NoError(t, err)
	require.NotNil(t, svc)
	assert.True(t, svc.TLS.Insecure)
	assert.False(t, svc.Auth.Enabled)
}

// ── ListProviders ─────────────────────────────────────────────────────────────

func TestListProviders(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name                string
		req                 *ListProvidersRequest
		wantTemplateID      string
		wantRequirementsSet bool
		wantPageSize        int32
		wantPageToken       string
	}{
		{
			name: "no_filters",
			req:  NewListProvidersRequest(),
		},
		{
			name:           "with_template_id",
			req:            NewListProvidersRequest().WithTemplateID("aes-256"),
			wantTemplateID: "aes-256",
		},
		{
			name:                "with_requirements",
			req:                 NewListProvidersRequest().WithRequirements(&types.ProviderRequirements{}),
			wantRequirementsSet: true,
		},
		{
			name:         "with_page_size",
			req:          NewListProvidersRequest().WithPageSize(20),
			wantPageSize: 20,
		},
		{
			name:          "with_page_token",
			req:           NewListProvidersRequest().WithPageToken("tok-p1"),
			wantPageToken: "tok-p1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.ListProviders(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*services.ListProvidersRequest](mock)
			assert.Equal(t, tt.wantTemplateID, got.TemplateId)
			if tt.wantRequirementsSet {
				assert.NotNil(t, got.Requirements)
			}
			assert.Equal(t, tt.wantPageSize, got.PageSize)
			assert.Equal(t, tt.wantPageToken, got.PageToken)
		})
	}
}

// ── GetProvider ───────────────────────────────────────────────────────────────

func TestGetProvider(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name           string
		req            *GetProviderRequest
		wantProviderID string
	}{
		{
			name:           "by_id",
			req:            NewGetProviderRequest("hsm-provider"),
			wantProviderID: "hsm-provider",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.GetProvider(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*services.GetProviderRequest](mock)
			assert.Equal(t, tt.wantProviderID, got.ProviderId)
		})
	}
}

// ── RegisterProviderInstance ──────────────────────────────────────────────────

func TestRegisterProviderInstance(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	instance := &types.ProviderInstance{InstanceId: "inst-1"}

	_, err := client.RegisterProviderInstance(ctx, NewRegisterProviderInstanceRequest(instance))
	require.NoError(t, err)
	got := lastReq[*services.RegisterProviderInstanceRequest](mock)
	require.NotNil(t, got.Instance)
	assert.Equal(t, "inst-1", got.Instance.InstanceId)
}

// ── ListProviderInstances ─────────────────────────────────────────────────────

func TestListProviderInstances(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name                string
		req                 *ListProviderInstancesRequest
		wantProviderID      string
		wantRequirementsSet bool
		wantEnabledOnly     bool
	}{
		{
			name: "no_filters",
			req:  NewListProviderInstancesRequest(),
		},
		{
			name:           "with_provider_id",
			req:            NewListProviderInstancesRequest().WithProviderID("hsm-1"),
			wantProviderID: "hsm-1",
		},
		{
			name:                "with_requirements",
			req:                 NewListProviderInstancesRequest().WithRequirements(&types.ProviderRequirements{}),
			wantRequirementsSet: true,
		},
		{
			name:            "with_enabled_only",
			req:             NewListProviderInstancesRequest().WithEnabledOnly(true),
			wantEnabledOnly: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.ListProviderInstances(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*services.ListProviderInstancesRequest](mock)
			assert.Equal(t, tt.wantProviderID, got.ProviderId)
			if tt.wantRequirementsSet {
				assert.NotNil(t, got.Requirements)
			}
			assert.Equal(t, tt.wantEnabledOnly, got.EnabledOnly)
		})
	}
}

// ── GetProviderInstance ───────────────────────────────────────────────────────

func TestGetProviderInstance(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name           string
		req            *GetProviderInstanceRequest
		wantInstanceID string
	}{
		{
			name:           "by_id",
			req:            NewGetProviderInstanceRequest("inst-42"),
			wantInstanceID: "inst-42",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.GetProviderInstance(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*services.GetProviderInstanceRequest](mock)
			assert.Equal(t, tt.wantInstanceID, got.InstanceId)
		})
	}
}

// ── UpdateProviderInstance ────────────────────────────────────────────────────

func TestUpdateProviderInstance(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	instance := &types.ProviderInstance{InstanceId: "inst-upd"}

	_, err := client.UpdateProviderInstance(ctx, NewUpdateProviderInstanceRequest(instance))
	require.NoError(t, err)
	got := lastReq[*services.UpdateProviderInstanceRequest](mock)
	require.NotNil(t, got.Instance)
	assert.Equal(t, "inst-upd", got.Instance.InstanceId)
}

// ── DeleteProviderInstance ────────────────────────────────────────────────────

func TestDeleteProviderInstance(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name           string
		req            *DeleteProviderInstanceRequest
		wantInstanceID string
	}{
		{
			name:           "by_id",
			req:            NewDeleteProviderInstanceRequest("inst-del"),
			wantInstanceID: "inst-del",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.DeleteProviderInstance(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*services.DeleteProviderInstanceRequest](mock)
			assert.Equal(t, tt.wantInstanceID, got.InstanceId)
		})
	}
}

// ── MatchProviders ────────────────────────────────────────────────────────────

func TestMatchProviders(t *testing.T) {
	conn, mock := startServer(t)
	client := NewClient(conn)
	ctx := context.Background()

	tests := []struct {
		name                string
		req                 *MatchProvidersRequest
		wantTemplateID      string
		wantRequirementsSet bool
	}{
		{
			name:           "required_only",
			req:            NewMatchProvidersRequest("aes-256-tmpl"),
			wantTemplateID: "aes-256-tmpl",
		},
		{
			name:                "with_requirements",
			req:                 NewMatchProvidersRequest("tmpl").WithRequirements(&types.ProviderRequirements{}),
			wantRequirementsSet: true,
		},
		{
			name: "with_enabled_only",
			req:  NewMatchProvidersRequest("tmpl"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.MatchProviders(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*services.MatchProvidersRequest](mock)
			if tt.wantTemplateID != "" {
				assert.Equal(t, tt.wantTemplateID, got.TemplateId)
			}
			if tt.wantRequirementsSet {
				assert.NotNil(t, got.Requirements)
			}
		})
	}
}
