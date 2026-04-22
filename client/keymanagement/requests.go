package keymanagement

import (
	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/types"
)

// ── CreateKey ────────────────────────────────────────────────────────────────

// CreateKeyRequest builds a CreateKey request. Exactly one of WithScopeSpec or
// WithTemplateId must be called before passing this to Client.CreateKey.
type CreateKeyRequest struct {
	inner *messages.CreateKeyRequest
}

func NewCreateKeyRequest(name, policy string) *CreateKeyRequest {
	return &CreateKeyRequest{inner: &messages.CreateKeyRequest{Name: name, Policy: policy}}
}

func (r *CreateKeyRequest) WithProviderId(id string) *CreateKeyRequest {
	r.inner.ProviderId = id
	return r
}

func (r *CreateKeyRequest) WithProviderConfiguration(cfg map[string]string) *CreateKeyRequest {
	r.inner.ProviderConfiguration = cfg
	return r
}

func (r *CreateKeyRequest) WithScopeSpec(s *types.ScopeSpecification) *CreateKeyRequest {
	r.inner.KeySpecification = &messages.CreateKeyRequest_ScopeSpec{ScopeSpec: s}
	return r
}

func (r *CreateKeyRequest) WithTemplateId(id string) *CreateKeyRequest {
	r.inner.KeySpecification = &messages.CreateKeyRequest_TemplateId{TemplateId: id}
	return r
}

func (r *CreateKeyRequest) WithProviderRequirements(pr *types.ProviderRequirements) *CreateKeyRequest {
	r.inner.ProviderRequirements = pr
	return r
}

func (r *CreateKeyRequest) build() *messages.CreateKeyRequest { return r.inner }

// ── ReadKey ──────────────────────────────────────────────────────────────────

type ReadKeyRequest struct {
	inner *messages.ReadKeyRequest
}

func NewReadKeyRequest(name string) *ReadKeyRequest {
	return &ReadKeyRequest{inner: &messages.ReadKeyRequest{Name: name}}
}

func (r *ReadKeyRequest) build() *messages.ReadKeyRequest { return r.inner }

// ── ListKeys ─────────────────────────────────────────────────────────────────

type ListKeysRequest struct {
	inner *messages.ListKeysRequest
}

func NewListKeysRequest() *ListKeysRequest {
	return &ListKeysRequest{inner: &messages.ListKeysRequest{}}
}

func (r *ListKeysRequest) WithScopeSpec(s *types.ScopeSpecification) *ListKeysRequest {
	r.inner.ScopeSpec = s
	return r
}

func (r *ListKeysRequest) WithProviderId(id string) *ListKeysRequest {
	r.inner.ProviderId = id
	return r
}

func (r *ListKeysRequest) WithPolicy(policy string) *ListKeysRequest {
	r.inner.Policy = policy
	return r
}

func (r *ListKeysRequest) WithLifecycleState(state types.KeyLifecycleState) *ListKeysRequest {
	r.inner.LifecycleState = state
	return r
}

func (r *ListKeysRequest) WithPageSize(size int32) *ListKeysRequest {
	r.inner.PageSize = size
	return r
}

func (r *ListKeysRequest) WithPageToken(token string) *ListKeysRequest {
	r.inner.PageToken = token
	return r
}

func (r *ListKeysRequest) build() *messages.ListKeysRequest { return r.inner }

// ── DeleteKey ─────────────────────────────────────────────────────────────────

type DeleteKeyRequest struct {
	inner *messages.DeleteKeyRequest
}

func NewDeleteKeyRequest(name string) *DeleteKeyRequest {
	return &DeleteKeyRequest{inner: &messages.DeleteKeyRequest{Name: name}}
}

func (r *DeleteKeyRequest) build() *messages.DeleteKeyRequest { return r.inner }

// ── RotateKey ─────────────────────────────────────────────────────────────────

type RotateKeyRequest struct {
	inner *messages.RotateKeyRequest
}

func NewRotateKeyRequest(name string) *RotateKeyRequest {
	return &RotateKeyRequest{inner: &messages.RotateKeyRequest{Name: name}}
}

func (r *RotateKeyRequest) build() *messages.RotateKeyRequest { return r.inner }

// ── TransformKey ──────────────────────────────────────────────────────────────

// TransformKeyRequest builds a TransformKey request. Exactly one of
// WithScopeSpec or WithTemplateId must be called.
type TransformKeyRequest struct {
	inner *messages.TransformKeyRequest
}

func NewTransformKeyRequest(name string) *TransformKeyRequest {
	return &TransformKeyRequest{inner: &messages.TransformKeyRequest{Name: name}}
}

func (r *TransformKeyRequest) WithRetainKeyBytes(retain bool) *TransformKeyRequest {
	r.inner.RetainKeyBytes = retain
	return r
}

func (r *TransformKeyRequest) WithScopeSpec(s *types.ScopeSpecification) *TransformKeyRequest {
	r.inner.KeySpecification = &messages.TransformKeyRequest_ScopeSpec{ScopeSpec: s}
	return r
}

func (r *TransformKeyRequest) WithTemplateId(id string) *TransformKeyRequest {
	r.inner.KeySpecification = &messages.TransformKeyRequest_TemplateId{TemplateId: id}
	return r
}

func (r *TransformKeyRequest) build() *messages.TransformKeyRequest { return r.inner }

// ── UpdateKeyPolicy ───────────────────────────────────────────────────────────

type UpdateKeyPolicyRequest struct {
	inner *messages.UpdateKeyPolicyRequest
}

func NewUpdateKeyPolicyRequest(name, newPolicy string) *UpdateKeyPolicyRequest {
	return &UpdateKeyPolicyRequest{inner: &messages.UpdateKeyPolicyRequest{Name: name, NewPolicy: newPolicy}}
}

func (r *UpdateKeyPolicyRequest) build() *messages.UpdateKeyPolicyRequest { return r.inner }

// ── MigrateKey ────────────────────────────────────────────────────────────────

// MigrateKeyRequest builds a MigrateKey request. Exactly one of
// WithTargetInstanceId or WithProviderTarget must be called.
type MigrateKeyRequest struct {
	inner *messages.MigrateKeyRequest
}

func NewMigrateKeyRequest(name string, strategy messages.MigrationStrategy) *MigrateKeyRequest {
	return &MigrateKeyRequest{inner: &messages.MigrateKeyRequest{Name: name, Strategy: strategy}}
}

func (r *MigrateKeyRequest) WithTargetInstanceId(id string) *MigrateKeyRequest {
	r.inner.Target = &messages.MigrateKeyRequest_TargetInstanceId{TargetInstanceId: id}
	return r
}

func (r *MigrateKeyRequest) WithProviderTarget(pt *messages.ProviderTarget) *MigrateKeyRequest {
	r.inner.Target = &messages.MigrateKeyRequest_ProviderTarget{ProviderTarget: pt}
	return r
}

func (r *MigrateKeyRequest) WithScopeSpec(s *types.ScopeSpecification) *MigrateKeyRequest {
	r.inner.KeySpecification = &messages.MigrateKeyRequest_ScopeSpec{ScopeSpec: s}
	return r
}

func (r *MigrateKeyRequest) WithTemplateId(id string) *MigrateKeyRequest {
	r.inner.KeySpecification = &messages.MigrateKeyRequest_TemplateId{TemplateId: id}
	return r
}

func (r *MigrateKeyRequest) build() *messages.MigrateKeyRequest { return r.inner }

// ── ValidateKeyOperation ──────────────────────────────────────────────────────

// ValidateKeyOperationRequest builds a ValidateKeyOperation request. Exactly one
// of WithTransformIntent or WithMigrateIntent must be called.
type ValidateKeyOperationRequest struct {
	inner *messages.ValidateKeyOperationRequest
}

func NewValidateKeyOperationRequest(name string) *ValidateKeyOperationRequest {
	return &ValidateKeyOperationRequest{inner: &messages.ValidateKeyOperationRequest{Name: name}}
}

func (r *ValidateKeyOperationRequest) WithTransformIntent(intent *messages.ValidateTransformIntent) *ValidateKeyOperationRequest {
	r.inner.Intent = &messages.ValidateKeyOperationRequest_Transform{Transform: intent}
	return r
}

func (r *ValidateKeyOperationRequest) WithMigrateIntent(intent *messages.ValidateMigrateIntent) *ValidateKeyOperationRequest {
	r.inner.Intent = &messages.ValidateKeyOperationRequest_Migrate{Migrate: intent}
	return r
}

func (r *ValidateKeyOperationRequest) build() *messages.ValidateKeyOperationRequest { return r.inner }

// ── ExportKey ─────────────────────────────────────────────────────────────────

type ExportKeyRequest struct {
	inner *messages.ExportKeyRequest
}

func NewExportKeyRequest(name string, format types.KeyFormat) *ExportKeyRequest {
	return &ExportKeyRequest{inner: &messages.ExportKeyRequest{Name: name, Format: format}}
}

// WithWrappingKeyName is required when format is KEY_FORMAT_WRAPPED.
func (r *ExportKeyRequest) WithWrappingKeyName(keyName string) *ExportKeyRequest {
	r.inner.WrappingKeyName = keyName
	return r
}

func (r *ExportKeyRequest) build() *messages.ExportKeyRequest { return r.inner }

// ── ImportKey ─────────────────────────────────────────────────────────────────

// ImportKeyRequest builds an ImportKey request. Exactly one of WithScopeSpec or
// WithTemplateId must be called.
type ImportKeyRequest struct {
	inner *messages.ImportKeyRequest
}

func NewImportKeyRequest(name, policyName string, keyMaterial []byte, format types.KeyFormat) *ImportKeyRequest {
	return &ImportKeyRequest{inner: &messages.ImportKeyRequest{
		Name:        name,
		PolicyName:  policyName,
		KeyMaterial: keyMaterial,
		Format:      format,
	}}
}

// WithUnwrappingKeyName is required when format is KEY_FORMAT_WRAPPED.
func (r *ImportKeyRequest) WithUnwrappingKeyName(keyName string) *ImportKeyRequest {
	r.inner.UnwrappingKeyName = keyName
	return r
}

func (r *ImportKeyRequest) WithProviderId(id string) *ImportKeyRequest {
	r.inner.ProviderId = id
	return r
}

func (r *ImportKeyRequest) WithProviderConfiguration(cfg map[string]string) *ImportKeyRequest {
	r.inner.ProviderConfiguration = cfg
	return r
}

func (r *ImportKeyRequest) WithScopeSpec(s *types.ScopeSpecification) *ImportKeyRequest {
	r.inner.KeySpecification = &messages.ImportKeyRequest_ScopeSpec{ScopeSpec: s}
	return r
}

func (r *ImportKeyRequest) WithTemplateId(id string) *ImportKeyRequest {
	r.inner.KeySpecification = &messages.ImportKeyRequest_TemplateId{TemplateId: id}
	return r
}

func (r *ImportKeyRequest) build() *messages.ImportKeyRequest { return r.inner }
