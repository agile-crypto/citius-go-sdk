package keymanagement

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.ibm.com/citius/go-sdk/client/common"
	"github.ibm.com/citius/go-sdk/client/common/scope"
	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/services"
	"github.ibm.com/citius/go-sdk/gen/go/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// ── Mock server ───────────────────────────────────────────────────────────────

type mockKMSServer struct {
	services.UnsafeKeyManagementServiceServer
	mu   sync.Mutex
	reqs []any
}

var _ services.KeyManagementServiceServer = (*mockKMSServer)(nil)

func (m *mockKMSServer) capture(req any) {
	m.mu.Lock()
	m.reqs = append(m.reqs, req)
	m.mu.Unlock()
}

func lastReq[T any](m *mockKMSServer) T {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reqs[len(m.reqs)-1].(T)
}

func (m *mockKMSServer) CreateKey(_ context.Context, req *messages.CreateKeyRequest) (*messages.CreateKeyResponse, error) {
	m.capture(req)
	return &messages.CreateKeyResponse{}, nil
}

func (m *mockKMSServer) ReadKey(_ context.Context, req *messages.ReadKeyRequest) (*messages.ReadKeyResponse, error) {
	m.capture(req)
	return &messages.ReadKeyResponse{}, nil
}

func (m *mockKMSServer) ListKeys(_ context.Context, req *messages.ListKeysRequest) (*messages.ListKeysResponse, error) {
	m.capture(req)
	return &messages.ListKeysResponse{}, nil
}

func (m *mockKMSServer) DeleteKey(_ context.Context, req *messages.DeleteKeyRequest) (*messages.DeleteKeyResponse, error) {
	m.capture(req)
	return &messages.DeleteKeyResponse{}, nil
}

func (m *mockKMSServer) RotateKey(_ context.Context, req *messages.RotateKeyRequest) (*messages.RotateKeyResponse, error) {
	m.capture(req)
	return &messages.RotateKeyResponse{}, nil
}

func (m *mockKMSServer) TransformKey(_ context.Context, req *messages.TransformKeyRequest) (*messages.TransformKeyResponse, error) {
	m.capture(req)
	return &messages.TransformKeyResponse{}, nil
}

func (m *mockKMSServer) UpdateKeyPolicy(_ context.Context, req *messages.UpdateKeyPolicyRequest) (*messages.UpdateKeyPolicyResponse, error) {
	m.capture(req)
	return &messages.UpdateKeyPolicyResponse{}, nil
}

func (m *mockKMSServer) MigrateKey(_ context.Context, req *messages.MigrateKeyRequest) (*messages.MigrateKeyResponse, error) {
	m.capture(req)
	return &messages.MigrateKeyResponse{}, nil
}

func (m *mockKMSServer) ValidateKeyOperation(_ context.Context, req *messages.ValidateKeyOperationRequest) (*messages.ValidateKeyOperationResponse, error) {
	m.capture(req)
	return &messages.ValidateKeyOperationResponse{}, nil
}

func (m *mockKMSServer) ExportKey(_ context.Context, req *messages.ExportKeyRequest) (*messages.ExportKeyResponse, error) {
	m.capture(req)
	return &messages.ExportKeyResponse{}, nil
}

func (m *mockKMSServer) ImportKey(_ context.Context, req *messages.ImportKeyRequest) (*messages.ImportKeyResponse, error) {
	m.capture(req)
	return &messages.ImportKeyResponse{}, nil
}

// ── Test helpers ──────────────────────────────────────────────────────────────

func startServer(t *testing.T) (*grpc.ClientConn, *mockKMSServer) {
	t.Helper()
	mock := &mockKMSServer{}
	gs := grpc.NewServer()
	services.RegisterKeyManagementServiceServer(gs, mock)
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
	svc, err := cfg.Resolve(ctx, config.ServiceKeyManagement)
	require.NoError(t, err)
	require.NotNil(t, svc)
	assert.True(t, svc.TLS.Insecure)
	assert.False(t, svc.Auth.Enabled)
}

// ── CreateKey ─────────────────────────────────────────────────────────────────

func TestCreateKey(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	secProps := &common.SecurityProperties{
		SecurityStrength: 256,
	}
	provReqs := &common.ProviderRequirements{
		ConstantTime: true,
	}
	primitiveProps, err := common.NewPrimitiveSpecificProperties(
		common.WithNonMalleable(),
	)
	require.NoError(t, err)

	tests := []struct {
		name                            string
		req                             *CreateKeyRequest
		wantName                        string
		wantPolicy                      string
		wantProviderId                  string
		wantTemplateId                  string
		wantScopeSpecSet                bool
		wantSecurity                    *common.SecurityProperties
		wantScope                       scope.Scope
		wantAdditional                  map[string]string
		wantProviderCfg                 map[string]string
		wantProviderReqSet              bool
		wantProviderReqs                *common.ProviderRequirements
		wantProviderCfgLen              int
		wantPrimitiveSpecificProperties common.PrimitiveSpecificProperties
	}{
		{
			name:       "required_only",
			req:        NewCreateKeyRequest("k1", "pol1", scope.SignatureStandard),
			wantName:   "k1",
			wantPolicy: "pol1",
			wantScope:  scope.SignatureStandard,
		},
		{
			name:           "with_provider_id",
			req:            NewCreateKeyRequest("k2", "pol2", scope.SignatureStandard).WithProviderID("hsm-1"),
			wantName:       "k2",
			wantPolicy:     "pol2",
			wantProviderId: "hsm-1",
			wantScope:      scope.SignatureStandard,
		},
		{
			name:           "with_template_id",
			req:            NewCreateKeyRequest("k3", "pol3", scope.SignatureStandard).WithTemplateID("aes-256"),
			wantName:       "k3",
			wantPolicy:     "pol3",
			wantTemplateId: "aes-256",
			wantScope:      scope.SignatureStandard,
		},
		{
			name:             "with_sec_props",
			req:              NewCreateKeyRequest("k4", "pol4", scope.SignatureStandard).WithSecurityProperties(secProps),
			wantName:         "k4",
			wantPolicy:       "pol4",
			wantScopeSpecSet: true,
			wantScope:        scope.SignatureStandard,
			wantSecurity:     secProps,
		},
		{
			name:                            "with_primitive_props",
			req:                             NewCreateKeyRequest("k4", "pol4", scope.SignatureStandard).WithPrimitiveSpecificProperties(primitiveProps),
			wantName:                        "k4",
			wantPolicy:                      "pol4",
			wantScopeSpecSet:                true,
			wantScope:                       scope.SignatureStandard,
			wantPrimitiveSpecificProperties: primitiveProps,
		},
		{
			name:             "with_additional_props",
			req:              NewCreateKeyRequest("k4", "pol4", scope.SignatureStandard).WithAdditionalProperties(map[string]string{"vendor": "ibm"}),
			wantName:         "k4",
			wantPolicy:       "pol4",
			wantScopeSpecSet: true,
			wantScope:        scope.SignatureStandard,
			wantAdditional:   map[string]string{"vendor": "ibm"},
		},
		{
			name: "with_all_props",
			req: NewCreateKeyRequest("k4", "pol4", scope.SignatureStandard).
				WithSecurityProperties(secProps).
				WithPrimitiveSpecificProperties(primitiveProps).
				WithAdditionalProperties(map[string]string{"vendor": "ibm"}),
			wantName:                        "k4",
			wantPolicy:                      "pol4",
			wantScopeSpecSet:                true,
			wantScope:                       scope.SignatureStandard,
			wantSecurity:                    secProps,
			wantPrimitiveSpecificProperties: primitiveProps,
			wantAdditional:                  map[string]string{"vendor": "ibm"},
		},
		{
			name:               "with_provider_requirements",
			req:                NewCreateKeyRequest("k5", "pol5", scope.SignatureStandard).WithProviderRequirements(provReqs),
			wantName:           "k5",
			wantPolicy:         "pol5",
			wantProviderReqSet: true,
			wantProviderReqs:   provReqs,
			wantScope:          scope.SignatureStandard,
		},
		{
			name:               "with_provider_config",
			req:                NewCreateKeyRequest("k6", "pol6", scope.SignatureStandard).WithProviderConfiguration(map[string]string{"slot": "1"}),
			wantName:           "k6",
			wantPolicy:         "pol6",
			wantProviderCfgLen: 1,
			wantProviderCfg:    map[string]string{"slot": "1"},
			wantScope:          scope.SignatureStandard,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.CreateKey(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.CreateKeyRequest](mock)
			if tt.wantName != "" {
				assert.Equal(t, tt.wantName, got.Name)
			}
			if tt.wantPolicy != "" {
				assert.Equal(t, tt.wantPolicy, got.Policy)
			}
			assert.Equal(t, tt.wantProviderId, got.ProviderId)
			if tt.wantTemplateId != "" {
				spec, ok := got.KeySpecification.(*messages.CreateKeyRequest_TemplateId)
				require.True(t, ok)
				assert.Equal(t, tt.wantTemplateId, spec.TemplateId)
			} else {
				// TODO: once template is only optional, update
				spec, ok := got.KeySpecification.(*messages.CreateKeyRequest_ScopeSpec)
				require.True(t, ok)
				scopeSpec, err := common.ScopeSpecificationFromProto(spec.ScopeSpec)
				require.NoError(t, err, "Error converting scope specification from proto: %v", err)
				require.Equal(t, tt.wantScope, scopeSpec.Scope)
				if tt.wantSecurity != nil {
					require.Equal(t, tt.wantSecurity, scopeSpec.SecurityProps)
				}
				if len(tt.wantAdditional) > 0 {
					require.Equal(t, tt.wantAdditional, scopeSpec.AdditionalProps)
				}
				if tt.wantPrimitiveSpecificProperties != nil {
					require.Equal(t, tt.wantPrimitiveSpecificProperties, scopeSpec.PrimitiveSpecificProps)
				}
			}
			if tt.wantProviderReqSet {
				assert.NotNil(t, got.ProviderRequirements)
				require.Equal(t, tt.wantProviderReqs.ToProto(), got.ProviderRequirements)
			}
			assert.Len(t, got.ProviderConfiguration, tt.wantProviderCfgLen)
			if tt.wantProviderCfgLen > 0 {
				assert.Equal(t, tt.wantProviderCfg, got.ProviderConfiguration)
			}
		})
	}
}

// ── ReadKey ───────────────────────────────────────────────────────────────────

func TestReadKey(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	tests := []struct {
		name     string
		req      *ReadKeyRequest
		wantName string
	}{
		{name: "by_name", req: NewReadKeyRequest("my-key"), wantName: "my-key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.ReadKey(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.ReadKeyRequest](mock)
			assert.Equal(t, tt.wantName, got.Name)
		})
	}
}

// ── ListKeys ──────────────────────────────────────────────────────────────────

func TestListKeys(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	secProps := &common.SecurityProperties{
		SecurityStrength: 256,
	}
	sigProps, err := common.NewPrimitiveSpecificProperties(common.WithNonMalleable())
	require.NoError(t, err)

	tests := []struct {
		name               string
		req                *ListKeysRequest
		wantProviderId     string
		wantPolicy         string
		wantLifecycleState types.KeyLifecycleState
		wantPageSize       int32
		wantPageToken      string
		wantScopeSpecSet   bool
		wantScope          scope.Scope
		wantSecurity       *common.SecurityProperties
		wantAdditional     map[string]string
		wantPrimitiveProps common.PrimitiveSpecificProperties
	}{
		{
			name: "no_filters",
			req:  NewListKeysRequest(),
		},
		{
			name:           "with_provider_id",
			req:            NewListKeysRequest().WithProviderID("hsm-1"),
			wantProviderId: "hsm-1",
		},
		{
			name:       "with_policy",
			req:        NewListKeysRequest().WithPolicy("pol-x"),
			wantPolicy: "pol-x",
		},
		{
			name:               "with_lifecycle_state",
			req:                NewListKeysRequest().WithLifecycleState(types.KeyLifecycleState_KEY_LIFECYCLE_STATE_ACTIVE),
			wantLifecycleState: types.KeyLifecycleState_KEY_LIFECYCLE_STATE_ACTIVE,
		},
		{
			name:         "with_page_size",
			req:          NewListKeysRequest().WithPageSize(25),
			wantPageSize: 25,
		},
		{
			name:          "with_page_token",
			req:           NewListKeysRequest().WithPageToken("tok-abc"),
			wantPageToken: "tok-abc",
		},
		{
			name: "with_filter_properties",
			req: NewListKeysRequest().
				WithScope(scope.SignatureStandard).
				WithSecurityProperties(secProps).
				WithPrimitiveSpecificProperties(sigProps).
				WithAdditionalProperties(map[string]string{"env": "prod"}),
			wantScopeSpecSet:   true,
			wantScope:          scope.SignatureStandard,
			wantSecurity:       secProps,
			wantAdditional:     map[string]string{"env": "prod"},
			wantPrimitiveProps: sigProps,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.ListKeys(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.ListKeysRequest](mock)
			assert.Equal(t, tt.wantProviderId, got.ProviderId)
			assert.Equal(t, tt.wantPolicy, got.Policy)
			assert.Equal(t, tt.wantLifecycleState, got.LifecycleState)
			assert.Equal(t, tt.wantPageSize, got.PageSize)
			assert.Equal(t, tt.wantPageToken, got.PageToken)
			if tt.wantScopeSpecSet {
				assert.NotNil(t, got.ScopeSpec)
				scopeSpec, err := common.ScopeSpecificationFromProto(got.ScopeSpec)
				require.NoError(t, err, "Error converting scope specification from proto: %v", err)
				require.Equal(t, tt.wantScope, scopeSpec.Scope)
				if tt.wantSecurity != nil {
					require.Equal(t, tt.wantSecurity, scopeSpec.SecurityProps)
				}
				if len(tt.wantAdditional) > 0 {
					require.Equal(t, tt.wantAdditional, scopeSpec.AdditionalProps)
				}
				if tt.wantPrimitiveProps != nil {
					require.Equal(t, tt.wantPrimitiveProps, scopeSpec.PrimitiveSpecificProps)
				}
			}
		})
	}
}

// ── DeleteKey ─────────────────────────────────────────────────────────────────

func TestDeleteKey(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	tests := []struct {
		name     string
		req      *DeleteKeyRequest
		wantName string
	}{
		{name: "by_name", req: NewDeleteKeyRequest("key-to-delete"), wantName: "key-to-delete"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.DeleteKey(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.DeleteKeyRequest](mock)
			assert.Equal(t, tt.wantName, got.Name)
		})
	}
}

// ── RotateKey ─────────────────────────────────────────────────────────────────

func TestRotateKey(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	tests := []struct {
		name     string
		req      *RotateKeyRequest
		wantName string
	}{
		{name: "by_name", req: NewRotateKeyRequest("key-to-rotate"), wantName: "key-to-rotate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.RotateKey(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.RotateKeyRequest](mock)
			assert.Equal(t, tt.wantName, got.Name)
		})
	}
}

// ── TransformKey ──────────────────────────────────────────────────────────────

func TestTransformKey(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	secProps := &common.SecurityProperties{
		SecurityStrength: 256,
	}
	sigProps, err := common.NewPrimitiveSpecificProperties(common.WithNonMalleable())
	require.NoError(t, err)

	tests := []struct {
		name               string
		req                *TransformKeyRequest
		wantName           string
		wantRetain         bool
		wantTemplateId     string
		wantScopeSpecSet   bool
		wantScope          scope.Scope
		wantSecurity       *common.SecurityProperties
		wantNonMalleable   bool
		wantAdditional     map[string]string
		wantPrimitiveProps common.PrimitiveSpecificProperties
	}{
		{
			name:     "required_only",
			req:      NewTransformKeyRequest("k1", scope.SignatureStandard),
			wantName: "k1",
		},
		{
			name:       "with_retain",
			req:        NewTransformKeyRequest("k2", scope.SignatureStandard).WithRetainKeyBytes(true),
			wantName:   "k2",
			wantRetain: true,
		},
		{
			name:           "with_template_id",
			req:            NewTransformKeyRequest("k3", scope.SignatureStandard).WithTemplateID("rsa-2048"),
			wantTemplateId: "rsa-2048",
		},
		{
			name: "with_filter_properties",
			req: NewTransformKeyRequest("k4", scope.SignatureStandard).
				WithPrimitiveSpecificProperties(sigProps).
				WithAdditionalProperties(map[string]string{"env": "prod"}).
				WithSecurityProperties(secProps),
			wantScopeSpecSet:   true,
			wantScope:          scope.SignatureStandard,
			wantNonMalleable:   true,
			wantSecurity:       secProps,
			wantAdditional:     map[string]string{"env": "prod"},
			wantPrimitiveProps: sigProps,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.TransformKey(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.TransformKeyRequest](mock)
			if tt.wantName != "" {
				assert.Equal(t, tt.wantName, got.Name)
			}
			assert.Equal(t, tt.wantRetain, got.RetainKeyBytes)
			if tt.wantTemplateId != "" {
				spec, ok := got.KeySpecification.(*messages.TransformKeyRequest_TemplateId)
				require.True(t, ok)
				assert.Equal(t, tt.wantTemplateId, spec.TemplateId)
			}
			if tt.wantScopeSpecSet {
				assert.NotNil(t, got.KeySpecification)
				spec, ok := got.KeySpecification.(*messages.TransformKeyRequest_ScopeSpec)
				require.True(t, ok)
				scopeSpec, err := common.ScopeSpecificationFromProto(spec.ScopeSpec)
				require.NoError(t, err, "Error converting scope specification from proto: %v", err)
				require.Equal(t, tt.wantScope, scopeSpec.Scope)
				if tt.wantSecurity != nil {
					require.Equal(t, tt.wantSecurity, scopeSpec.SecurityProps)
				}
				if len(tt.wantAdditional) > 0 {
					require.Equal(t, tt.wantAdditional, scopeSpec.AdditionalProps)
				}
				if tt.wantPrimitiveProps != nil {
					require.Equal(t, tt.wantPrimitiveProps, scopeSpec.PrimitiveSpecificProps)
				}
				if tt.wantNonMalleable {
					signatureSpec, ok := scopeSpec.PrimitiveSpecificProps.(*common.SignatureProperties)
					require.True(t, ok)
					require.True(t, signatureSpec.NonMalleable)
				}
			}
		})
	}
}

// ── UpdateKeyPolicy ───────────────────────────────────────────────────────────

func TestUpdateKeyPolicy(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	tests := []struct {
		name          string
		req           *UpdateKeyPolicyRequest
		wantName      string
		wantNewPolicy string
	}{
		{
			name:          "basic",
			req:           NewUpdateKeyPolicyRequest("k1", "new-pol"),
			wantName:      "k1",
			wantNewPolicy: "new-pol",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.UpdateKeyPolicy(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.UpdateKeyPolicyRequest](mock)
			assert.Equal(t, tt.wantName, got.Name)
			assert.Equal(t, tt.wantNewPolicy, got.NewPolicy)
		})
	}
}

// ── MigrateKey ────────────────────────────────────────────────────────────────

func TestMigrateKey(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	props := &common.SecurityProperties{
		SecurityStrength: 256,
	}
	sigProps, err := common.NewPrimitiveSpecificProperties(common.WithNonMalleable())
	require.NoError(t, err)

	tests := []struct {
		name                 string
		req                  *MigrateKeyRequest
		wantName             string
		wantStrategy         messages.MigrationStrategy
		wantTargetInstanceId string
		wantScopeSpecSet     bool
		wantScope            scope.Scope
		wantSecurity         *common.SecurityProperties
		wantTemplateId       string
		wantTargetId         string
		wantTargetCfg        map[string]string
		wantPrimitiveProps   common.PrimitiveSpecificProperties
		wantAdditional       map[string]string
	}{
		{
			name:         "required_only",
			req:          NewMigrateKeyRequest("k1", messages.MigrationStrategy_MIGRATION_STRATEGY_PROVIDER_SWITCH).WithProviderTarget("hsm-1", nil),
			wantName:     "k1",
			wantStrategy: messages.MigrationStrategy_MIGRATION_STRATEGY_PROVIDER_SWITCH,
		},
		{
			name:                 "with_target_instance",
			req:                  NewMigrateKeyRequest("k2", messages.MigrationStrategy_MIGRATION_STRATEGY_EXTRACT_AND_IMPORT).WithTargetInstanceID("inst-1"),
			wantName:             "k2",
			wantTargetInstanceId: "inst-1",
		},
		{
			name:           "with_template_id",
			req:            NewMigrateKeyRequest("k3", messages.MigrationStrategy_MIGRATION_STRATEGY_PROVIDER_SWITCH).WithTemplateID("ec-p256").WithTargetInstanceID("inst-1"),
			wantTemplateId: "ec-p256",
		},
		{
			name: "with_filter_properties",
			req: NewMigrateKeyRequest("k4", messages.MigrationStrategy_MIGRATION_STRATEGY_PROVIDER_SWITCH).
				WithScope(scope.SignatureStandard).
				WithSecurityProperties(props).
				WithAdditionalProperties(map[string]string{"key": "value"}).
				WithPrimitiveSpecificProperties(sigProps).
				WithTargetInstanceID("inst-1"),
			wantScopeSpecSet:     true,
			wantScope:            scope.SignatureStandard,
			wantSecurity:         props,
			wantAdditional:       map[string]string{"key": "value"},
			wantTargetInstanceId: "inst-1",
			wantPrimitiveProps:   sigProps,
		},
		{
			name: "with_provider_target",
			req: NewMigrateKeyRequest("k5", messages.MigrationStrategy_MIGRATION_STRATEGY_PROVIDER_SWITCH).
				WithProviderTarget("hsm-2", map[string]string{"slot": "2"}),
			wantStrategy:  messages.MigrationStrategy_MIGRATION_STRATEGY_PROVIDER_SWITCH,
			wantTargetId:  "hsm-2",
			wantTargetCfg: map[string]string{"slot": "2"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.MigrateKey(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.MigrateKeyRequest](mock)
			if tt.wantName != "" {
				assert.Equal(t, tt.wantName, got.Name)
			}
			if tt.wantStrategy != 0 {
				assert.Equal(t, tt.wantStrategy, got.Strategy)
			}
			if tt.wantTargetInstanceId != "" {
				target, ok := got.Target.(*messages.MigrateKeyRequest_TargetInstanceId)
				require.True(t, ok)
				assert.Equal(t, tt.wantTargetInstanceId, target.TargetInstanceId)
			}
			if tt.wantTargetId != "" {
				target, ok := got.Target.(*messages.MigrateKeyRequest_ProviderTarget)
				require.True(t, ok)
				require.Equal(t, tt.wantTargetId, target.ProviderTarget.ProviderId)
				assert.Equal(t, tt.wantTargetCfg, target.ProviderTarget.Configuration)
			}
			if tt.wantTemplateId != "" {
				spec, ok := got.KeySpecification.(*messages.MigrateKeyRequest_TemplateId)
				require.True(t, ok)
				assert.Equal(t, tt.wantTemplateId, spec.TemplateId)
			}
			if tt.wantScopeSpecSet {
				assert.NotNil(t, got.KeySpecification)
				spec, ok := got.KeySpecification.(*messages.MigrateKeyRequest_ScopeSpec)
				require.True(t, ok)
				scopeSpec, err := common.ScopeSpecificationFromProto(spec.ScopeSpec)
				require.NoError(t, err, "Error converting scope specification from proto: %v", err)
				require.Equal(t, tt.wantScope, scopeSpec.Scope)
				if tt.wantSecurity != nil {
					require.Equal(t, tt.wantSecurity, scopeSpec.SecurityProps)
				}
				if len(tt.wantAdditional) > 0 {
					require.Equal(t, tt.wantAdditional, scopeSpec.AdditionalProps)
				}
				if tt.wantPrimitiveProps != nil {
					require.Equal(t, tt.wantPrimitiveProps, scopeSpec.PrimitiveSpecificProps)
				}
			}
		})
	}
}

// ── ValidateKeyOperation ──────────────────────────────────────────────────────

func TestValidateTransformKeyOperation(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	secProps := &common.SecurityProperties{
		SecurityStrength: 256,
	}
	sigProps, err := common.NewPrimitiveSpecificProperties(common.WithNonMalleable())
	require.NoError(t, err)

	tests := []struct {
		name               string
		req                *TransformKeyRequest
		wantName           string
		wantRetain         bool
		wantTemplateId     string
		wantScopeSpecSet   bool
		wantScope          scope.Scope
		wantSecurity       *common.SecurityProperties
		wantNonMalleable   bool
		wantAdditional     map[string]string
		wantPrimitiveProps common.PrimitiveSpecificProperties
	}{
		{
			name:     "required_only",
			req:      NewTransformKeyRequest("k1", scope.SignatureStandard),
			wantName: "k1",
		},
		{
			name:       "with_retain",
			req:        NewTransformKeyRequest("k2", scope.SignatureStandard).WithRetainKeyBytes(true),
			wantName:   "k2",
			wantRetain: true,
		},
		{
			name:           "with_template_id",
			req:            NewTransformKeyRequest("k3", scope.SignatureStandard).WithTemplateID("rsa-2048"),
			wantTemplateId: "rsa-2048",
		},
		{
			name: "with_filter_properties",
			req: NewTransformKeyRequest("k4", scope.SignatureStandard).
				WithPrimitiveSpecificProperties(sigProps).
				WithSecurityProperties(secProps).
				WithAdditionalProperties(map[string]string{"prop1": "value1"}),
			wantScopeSpecSet:   true,
			wantScope:          scope.SignatureStandard,
			wantNonMalleable:   true,
			wantSecurity:       secProps,
			wantAdditional:     map[string]string{"prop1": "value1"},
			wantPrimitiveProps: sigProps,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			validateReq, err := NewValidateTransformKeyRequest(tt.req)
			require.NoError(t, err)
			_, err = client.ValidateKeyOperation(ctx, validateReq)
			require.NoError(t, err)
			got := lastReq[*messages.ValidateKeyOperationRequest](mock)
			if tt.wantName != "" {
				require.Equal(t, tt.wantName, got.Name)
			}
			intent, ok := got.Intent.(*messages.ValidateKeyOperationRequest_Transform)
			require.True(t, ok)
			require.NotNil(t, intent.Transform)
			require.NotNil(t, intent.Transform.KeySpecification)
			if tt.wantRetain {
				require.True(t, intent.Transform.PreferRetainBytes)
			}
			if tt.wantTemplateId != "" {
				spec, ok := intent.Transform.KeySpecification.(*messages.ValidateTransformIntent_TemplateId)
				require.True(t, ok)
				assert.Equal(t, tt.wantTemplateId, spec.TemplateId)
			}
			if tt.wantScopeSpecSet {
				spec, ok := intent.Transform.KeySpecification.(*messages.ValidateTransformIntent_ScopeSpec)
				require.True(t, ok)
				scopeSpec, err := common.ScopeSpecificationFromProto(spec.ScopeSpec)
				require.NoError(t, err, "Error converting scope specification from proto: %v", err)
				require.Equal(t, tt.wantScope, scopeSpec.Scope)
				if tt.wantSecurity != nil {
					require.Equal(t, tt.wantSecurity, scopeSpec.SecurityProps)
				}
				if len(tt.wantAdditional) > 0 {
					require.Equal(t, tt.wantAdditional, scopeSpec.AdditionalProps)
				}
				if tt.wantPrimitiveProps != nil {
					require.Equal(t, tt.wantPrimitiveProps, scopeSpec.PrimitiveSpecificProps)
				}
				if tt.wantNonMalleable {
					signatureSpec, ok := spec.ScopeSpec.ScopeSpec.(*types.ScopeSpecification_Signature)
					require.True(t, ok)
					require.True(t, *signatureSpec.Signature.NonMalleable)
				}
			}
		})
	}
}

func TestValidateMigrateKeyOperation(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()
	props := &common.SecurityProperties{
		SecurityStrength: 256,
	}
	sigProps, err := common.NewPrimitiveSpecificProperties(common.WithNonMalleable())
	require.NoError(t, err)

	tests := []struct {
		name                 string
		req                  *MigrateKeyRequest
		wantName             string
		wantStrategy         messages.MigrationStrategy
		wantTargetInstanceId string
		wantScopeSpecSet     bool
		wantScope            scope.Scope
		wantSecurity         *common.SecurityProperties
		wantTemplateId       string
		wantTargetId         string
		wantTargetCfg        map[string]string
		wantAdditional       map[string]string
		wantPrimitiveProps   common.PrimitiveSpecificProperties
	}{
		{
			name:         "required_only",
			req:          NewMigrateKeyRequest("k1", messages.MigrationStrategy_MIGRATION_STRATEGY_PROVIDER_SWITCH).WithProviderTarget("hsm-1", nil),
			wantName:     "k1",
			wantStrategy: messages.MigrationStrategy_MIGRATION_STRATEGY_PROVIDER_SWITCH,
		},
		{
			name:                 "with_target_instance",
			req:                  NewMigrateKeyRequest("k2", messages.MigrationStrategy_MIGRATION_STRATEGY_EXTRACT_AND_IMPORT).WithTargetInstanceID("inst-1"),
			wantName:             "k2",
			wantTargetInstanceId: "inst-1",
		},
		{
			name:           "with_template_id",
			req:            NewMigrateKeyRequest("k3", messages.MigrationStrategy_MIGRATION_STRATEGY_PROVIDER_SWITCH).WithTemplateID("ec-p256").WithTargetInstanceID("inst-1"),
			wantTemplateId: "ec-p256",
		},
		{
			name: "with_filter_properties_for_transformation",
			req: NewMigrateKeyRequest("k4", messages.MigrationStrategy_MIGRATION_STRATEGY_PROVIDER_SWITCH).
				WithScope(scope.SignatureStandard).
				WithAdditionalProperties(map[string]string{"filter": "value"}).
				WithSecurityProperties(props).
				WithPrimitiveSpecificProperties(sigProps).
				WithTargetInstanceID("inst-1"),
			wantScopeSpecSet:     true,
			wantScope:            scope.SignatureStandard,
			wantSecurity:         props,
			wantAdditional:       map[string]string{"filter": "value"},
			wantTargetInstanceId: "inst-1",
			wantPrimitiveProps:   sigProps,
		},
		{
			name: "with_provider_target",
			req: NewMigrateKeyRequest("k5", messages.MigrationStrategy_MIGRATION_STRATEGY_PROVIDER_SWITCH).
				WithProviderTarget("hsm-2", map[string]string{"slot": "2"}),
			wantStrategy:  messages.MigrationStrategy_MIGRATION_STRATEGY_PROVIDER_SWITCH,
			wantTargetId:  "hsm-2",
			wantTargetCfg: map[string]string{"slot": "2"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			validateReq, err := NewValidateMigrateKeyRequest(tt.req)
			require.NoError(t, err)
			_, err = client.ValidateKeyOperation(ctx, validateReq)
			require.NoError(t, err)
			got := lastReq[*messages.ValidateKeyOperationRequest](mock)
			if tt.wantName != "" {
				assert.Equal(t, tt.wantName, got.Name)
			}
			intent, ok := got.Intent.(*messages.ValidateKeyOperationRequest_Migrate)
			require.True(t, ok)
			require.NotNil(t, intent.Migrate)
			if tt.wantStrategy != 0 {
				assert.Equal(t, tt.wantStrategy, intent.Migrate.PreferredStrategy)
			}
			if tt.wantTargetInstanceId != "" {
				target, ok := intent.Migrate.Target.(*messages.ValidateMigrateIntent_TargetInstanceId)
				require.True(t, ok)
				assert.Equal(t, tt.wantTargetInstanceId, target.TargetInstanceId)
			}
			if tt.wantTargetId != "" {
				target, ok := intent.Migrate.Target.(*messages.ValidateMigrateIntent_TargetProviderId)
				require.True(t, ok)
				require.Equal(t, tt.wantTargetId, target.TargetProviderId)
			}
			// TODO: Update if validate migrate request supports algorithm migration evaluation
			// if tt.wantTemplateId != "" {
			// 	require.NotNil(t, intent.Migrate.)
			// 	spec, ok := got.KeySpecification.(*messages.MigrateKeyRequest_TemplateId)
			// 	require.True(t, ok)
			// 	assert.Equal(t, tt.wantTemplateId, spec.TemplateId)
			// }
			// if tt.wantScopeSpecSet {
			// 	assert.NotNil(t, got.KeySpecification)
			// 	spec, ok := got.KeySpecification.(*messages.MigrateKeyRequest_ScopeSpec)
			// 	require.True(t, ok)
			// 	scope, security, _ := extractScopeSpecFields(spec.ScopeSpec)
			// 	require.Equal(t, tt.wantScope.ToProto(), scope)
			// 	if tt.wantSecurity != nil {
			// 		require.Equal(t, tt.wantSecurity.ToProto(), security)
			// 	}
			// }
		})
	}
}

// ── ExportKey ─────────────────────────────────────────────────────────────────

func TestExportKey(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	tests := []struct {
		name                string
		req                 *ExportKeyRequest
		wantName            string
		wantFormat          types.KeyFormat
		wantWrappingKeyName string
	}{
		{
			name:       "basic",
			req:        NewExportKeyRequest("k1", types.KeyFormat_KEY_FORMAT_RAW),
			wantName:   "k1",
			wantFormat: types.KeyFormat_KEY_FORMAT_RAW,
		},
		{
			name:                "with_wrapping_key",
			req:                 NewExportKeyRequest("k2", types.KeyFormat_KEY_FORMAT_WRAPPED).WithWrappingKeyName("wrap-key"),
			wantName:            "k2",
			wantFormat:          types.KeyFormat_KEY_FORMAT_WRAPPED,
			wantWrappingKeyName: "wrap-key",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.ExportKey(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.ExportKeyRequest](mock)
			assert.Equal(t, tt.wantName, got.Name)
			assert.Equal(t, tt.wantFormat, got.Format)
			assert.Equal(t, tt.wantWrappingKeyName, got.WrappingKeyName)
		})
	}
}

// ── ImportKey ─────────────────────────────────────────────────────────────────

func TestImportKey(t *testing.T) {
	conn, mock := startServer(t)
	client := newClient(conn)
	ctx := context.Background()

	keyMaterial := []byte("raw-key-bytes")
	secProps := &common.SecurityProperties{
		SecurityStrength: 256,
	}
	sigProps, err := common.NewPrimitiveSpecificProperties(common.WithNonMalleable())
	require.NoError(t, err)

	tests := []struct {
		name                            string
		req                             *ImportKeyRequest
		wantName                        string
		wantPolicy                      string
		wantFormat                      types.KeyFormat
		wantUnwrappingKeyName           string
		wantKeyMaterial                 []byte
		wantProviderId                  string
		wantTemplateId                  string
		wantScopeSpecSet                bool
		wantSecurity                    *common.SecurityProperties
		wantScope                       scope.Scope
		wantAdditional                  map[string]string
		wantProviderCfg                 map[string]string
		wantProviderCfgLen              int
		wantPrimitiveSpecificProperties common.PrimitiveSpecificProperties
	}{
		{
			name:            "required_only",
			req:             NewImportKeyRequest("k1", "pol1", scope.SignatureStandard, keyMaterial, types.KeyFormat_KEY_FORMAT_RAW),
			wantName:        "k1",
			wantPolicy:      "pol1",
			wantScope:       scope.SignatureStandard,
			wantFormat:      types.KeyFormat_KEY_FORMAT_RAW,
			wantKeyMaterial: keyMaterial,
		},
		{
			name: "with_unwrapping_key",
			req: NewImportKeyRequest("k2", "pol2", scope.SignatureStandard, keyMaterial, types.KeyFormat_KEY_FORMAT_WRAPPED).
				WithUnwrappingKeyName("unwrap-key"),
			wantUnwrappingKeyName: "unwrap-key",
			wantFormat:            types.KeyFormat_KEY_FORMAT_WRAPPED,
			wantKeyMaterial:       keyMaterial,
			wantScope:             scope.SignatureStandard,
		},
		{
			name: "with_provider_id",
			req: NewImportKeyRequest("k2", "pol2", scope.SignatureStandard, keyMaterial,
				types.KeyFormat_KEY_FORMAT_RAW).WithProviderID("hsm-1"),
			wantName:        "k2",
			wantPolicy:      "pol2",
			wantProviderId:  "hsm-1",
			wantScope:       scope.SignatureStandard,
			wantFormat:      types.KeyFormat_KEY_FORMAT_RAW,
			wantKeyMaterial: keyMaterial,
		},
		{
			name: "with_template_id",
			req: NewImportKeyRequest("k3", "pol3", scope.SignatureStandard, keyMaterial,
				types.KeyFormat_KEY_FORMAT_RAW).WithTemplateID("aes-256"),
			wantName:        "k3",
			wantPolicy:      "pol3",
			wantTemplateId:  "aes-256",
			wantScope:       scope.SignatureStandard,
			wantKeyMaterial: keyMaterial,
			wantFormat:      types.KeyFormat_KEY_FORMAT_RAW,
		},
		{
			name: "with_filter_properties",
			req: NewImportKeyRequest("k4", "pol4", scope.SignatureStandard, keyMaterial,
				types.KeyFormat_KEY_FORMAT_RAW).
				WithSecurityProperties(secProps).
				WithAdditionalProperties(map[string]string{"env": "prod"}).
				WithPrimitiveSpecificProperties(sigProps),
			wantName:                        "k4",
			wantPolicy:                      "pol4",
			wantScopeSpecSet:                true,
			wantScope:                       scope.SignatureStandard,
			wantSecurity:                    secProps,
			wantKeyMaterial:                 keyMaterial,
			wantFormat:                      types.KeyFormat_KEY_FORMAT_RAW,
			wantPrimitiveSpecificProperties: sigProps,
			wantAdditional:                  map[string]string{"env": "prod"},
		},
		{
			name: "with_provider_ID_and_config",
			req: NewImportKeyRequest("k5", "pol5", scope.SignatureStandard, keyMaterial,
				types.KeyFormat_KEY_FORMAT_RAW).
				WithProviderID("hsm-1").
				WithProviderConfiguration(map[string]string{"slot": "1"}),
			wantName:           "k5",
			wantPolicy:         "pol5",
			wantScope:          scope.SignatureStandard,
			wantKeyMaterial:    keyMaterial,
			wantFormat:         types.KeyFormat_KEY_FORMAT_RAW,
			wantProviderId:     "hsm-1",
			wantProviderCfgLen: 1,
			wantProviderCfg:    map[string]string{"slot": "1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.ImportKey(ctx, tt.req)
			require.NoError(t, err)
			got := lastReq[*messages.ImportKeyRequest](mock)
			if tt.wantName != "" {
				assert.Equal(t, tt.wantName, got.Name)
			}
			if tt.wantPolicy != "" {
				assert.Equal(t, tt.wantPolicy, got.PolicyName)
			}
			require.Equal(t, tt.wantFormat, got.Format)
			require.Equal(t, tt.wantKeyMaterial, got.KeyMaterial)
			if len(tt.wantUnwrappingKeyName) > 0 {
				require.Equal(t, tt.wantUnwrappingKeyName, got.UnwrappingKeyName)
			} else {
				require.Empty(t, got.UnwrappingKeyName)
			}
			assert.Equal(t, tt.wantProviderId, got.ProviderId)
			if tt.wantTemplateId != "" {
				spec, ok := got.KeySpecification.(*messages.ImportKeyRequest_TemplateId)
				require.True(t, ok)
				assert.Equal(t, tt.wantTemplateId, spec.TemplateId)
			} else {
				require.NotNil(t, got.KeySpecification)
				// TODO: once template is only optional, update
				spec, ok := got.KeySpecification.(*messages.ImportKeyRequest_ScopeSpec)
				require.True(t, ok)
				scopeSpec, err := common.ScopeSpecificationFromProto(spec.ScopeSpec)
				require.NoError(t, err, "Error converting scope specification from proto: %v", err)
				require.Equal(t, tt.wantScope, scopeSpec.Scope)
				if tt.wantSecurity != nil {
					require.Equal(t, tt.wantSecurity, scopeSpec.SecurityProps)
				}
				if len(tt.wantAdditional) > 0 {
					require.Equal(t, tt.wantAdditional, scopeSpec.AdditionalProps)
				}
				if tt.wantPrimitiveSpecificProperties != nil {
					require.Equal(t, tt.wantPrimitiveSpecificProperties, scopeSpec.PrimitiveSpecificProps)
				}
			}
			assert.Len(t, got.ProviderConfiguration, tt.wantProviderCfgLen)
			if tt.wantProviderCfgLen > 0 {
				assert.Equal(t, tt.wantProviderCfg, got.ProviderConfiguration)
			}
		})
	}
}
func TestValidateInputs(t *testing.T) {
	t.Fatal("implement test to validate bad inputs are rejected with appropriate errors")
}
