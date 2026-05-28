package keymanagement

import (
	"fmt"

	"github.ibm.com/citius/go-sdk/client/common"
	"github.ibm.com/citius/go-sdk/client/common/scope"
	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/types"
)

// ── CreateKey ────────────────────────────────────────────────────────────────

// createKeyRequest builds a CreateKey request. Exactly one of WithScopeSpec or
// WithTemplateId must be called before passing this to Client.CreateKey.
type CreateKeyRequest struct {
	keyName      string
	policyName   string
	scope        scope.Scope
	templateID   string
	providerReqs *common.ProviderRequirements
	providerID   string
	providerCfg  map[string]string
	scopeSpec    *types.ScopeSpecification
}

// Creates a [CreateKeyRequest] with the required parameters: keyName, policyName, and scope,
// ready for use. Additional optional parameters can be set using the available builder methods.
func NewCreateKeyRequest(keyName, policyName string, scope scope.Scope) *CreateKeyRequest {
	return &CreateKeyRequest{
		keyName:      keyName,
		policyName:   policyName,
		scope:        scope,
		templateID:   "",
		providerReqs: nil,
		providerID:   "",
		providerCfg:  nil,
		scopeSpec:    nil,
	}
}

// WithTemplateID sets the ID of the key template to use for key creation. If not set,
// a template will be automatically selected based on the scope and policy.
// Cannot be used together with WithScopeSpecification.
func (r *CreateKeyRequest) WithTemplateID(id string) *CreateKeyRequest {
	r.templateID = id
	return r
}

// WithProviderRequirements sets the requirements that the provider used to host the key
// must satisfy.
func (r *CreateKeyRequest) WithProviderRequirements(pr *common.ProviderRequirements) *CreateKeyRequest {
	r.providerReqs = pr
	return r
}

// WithProviderID sets the ID of the provider to use for key creation. If not set, a provider
// will be automatically selected based on the policy.
func (r *CreateKeyRequest) WithProviderID(id string) *CreateKeyRequest {
	r.providerID = id
	return r
}

// WithProviderConfiguration sets provider-specific configuration parameters for key creation.
func (r *CreateKeyRequest) WithProviderConfiguration(cfg map[string]string) *CreateKeyRequest {
	r.providerCfg = cfg
	return r
}

// WithScopeSpec sets the scope specification for the key to be created.
// Such specification behaves as a filter on the set of key templates considered for the creation.
//
// Options available depends on the primitive associated with the scope. Options are not checked,
// meaning that it is possible to set signature-specific options (eg. non-malleability) on a non-signature scope,
// but such options will be ignored.
//
// Available options for all primitives:
//   - WithSecurityProperties: sets the security properties the key template must satisfy.
//   - WithAdditionalProperties: sets additional properties (eg. vendor-specific) to be sent with the request.
//
// Signature-specific options:
//   - WithNonMalleable: indicates that the signatures produced by the key should be non-malleable.
//   - WithDeterministic: indicates that the signatures produced by the key should be deterministic.
//
// AEAD-specific options:
//   - WithNonceMisuseResistance: indicates that the key should be resistant to nonce misuse.
//
// Key agreement-specific options:
//   - WithForwardSecrecy: indicates that the key should provide forward secrecy.
//
// KDF-specific options:
//   - WithMemoryHard: indicates that the key should be memory-hard.
func (r *CreateKeyRequest) WithScopeSpec(opts ...Option) *CreateKeyRequest {
	r.scopeSpec = buildScopeSpecification(r.scope, opts...)
	return r
}

func (r *CreateKeyRequest) build() (*messages.CreateKeyRequest, error) {
	// TODO: Update once template ID is only optional
	if r.templateID != "" && r.scopeSpec != nil {
		return nil, fmt.Errorf("only one of template ID or scope specification can be set")
	}
	res := &messages.CreateKeyRequest{
		Name:                  r.keyName,
		Policy:                r.policyName,
		ProviderId:            r.providerID,
		ProviderConfiguration: r.providerCfg,
		ProviderRequirements:  r.providerReqs.ToProto(),
	}
	if r.scopeSpec != nil {
		res.KeySpecification = &messages.CreateKeyRequest_ScopeSpec{
			ScopeSpec: r.scopeSpec,
		}
	} else if r.templateID != "" {
		res.KeySpecification = &messages.CreateKeyRequest_TemplateId{
			TemplateId: r.templateID,
		}
	} else {
		res.KeySpecification = &messages.CreateKeyRequest_ScopeSpec{
			ScopeSpec: buildScopeSpecification(r.scope),
		}
	}
	return res, nil
}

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

// NewListKeysRequest creates a ListKeysRequest with no filters, ready to be used for listing all keys.
// Optional filters can be set using the available builder methods.
func NewListKeysRequest() *ListKeysRequest {
	return &ListKeysRequest{inner: &messages.ListKeysRequest{}}
}

// WithScopeSpec sets the scope specification for listing keys, that is used as a filter
// on the set of keys to be returned. Only keys matching the scope arguments and satisfying the
// scope specification options will be returned.
//
// Options available depends on the primitive associated with the scope. Options are not checked,
// meaning that it is possible to set signature-specific options (eg. non-malleability) on a non-signature scope,
// but such options will be ignored.
//
// Available options for all primitives:
//   - WithSecurityProperties: sets the security properties the key template must satisfy.
//   - WithAdditionalProperties: sets additional properties (eg. vendor-specific) to be sent with the request.
//
// Signature-specific options:
//   - WithNonMalleable: indicates that the signatures produced by the key should be non-malleable.
//   - WithDeterministic: indicates that the signatures produced by the key should be deterministic.
//
// AEAD-specific options:
//   - WithNonceMisuseResistance: indicates that the key should be resistant to nonce misuse.
//
// Key agreement-specific options:
//   - WithForwardSecrecy: indicates that the key should provide forward secrecy.
//
// KDF-specific options:
//   - WithMemoryHard: indicates that the key should be memory-hard.
func (r *ListKeysRequest) WithScopeSpec(scope scope.Scope, opts ...Option) *ListKeysRequest {
	r.inner.ScopeSpec = buildScopeSpecification(scope, opts...)
	return r
}

// WithProviderId sets the provider ID to be used as a filter for listing keys.
// Only keys associated with the specified provider will be returned.
func (r *ListKeysRequest) WithProviderID(id string) *ListKeysRequest {
	r.inner.ProviderId = id
	return r
}

// WithPolicy sets the policy name to be used as a filter for listing keys.
// Only keys associated with the specified policy will be returned.
func (r *ListKeysRequest) WithPolicy(policy string) *ListKeysRequest {
	r.inner.Policy = policy
	return r
}

// WithLifecycleState sets the lifecycle state to be used as a filter for listing keys.
// Only keys in the specified lifecycle state will be returned.
func (r *ListKeysRequest) WithLifecycleState(state types.KeyLifecycleState) *ListKeysRequest {
	r.inner.LifecycleState = state
	return r
}

// WithPageSize sets the page size for paginated listing of keys.
func (r *ListKeysRequest) WithPageSize(size int32) *ListKeysRequest {
	r.inner.PageSize = size
	return r
}

// WithPageToken sets the page token for paginated listing of keys.
func (r *ListKeysRequest) WithPageToken(token string) *ListKeysRequest {
	r.inner.PageToken = token
	return r
}

func (r *ListKeysRequest) build() *messages.ListKeysRequest { return r.inner }

// ── DeleteKey ─────────────────────────────────────────────────────────────────

type DeleteKeyRequest struct {
	inner *messages.DeleteKeyRequest
}

// NewDeleteKeyRequest creates a DeleteKeyRequest for the specified key name, ready to be used for deleting the key.
func NewDeleteKeyRequest(name string) *DeleteKeyRequest {
	return &DeleteKeyRequest{inner: &messages.DeleteKeyRequest{Name: name}}
}

func (r *DeleteKeyRequest) build() *messages.DeleteKeyRequest { return r.inner }

// ── RotateKey ─────────────────────────────────────────────────────────────────

type RotateKeyRequest struct {
	inner *messages.RotateKeyRequest
}

// NewRotateKeyRequest creates a RotateKeyRequest for the specified key name, ready to be used for rotating the key.
func NewRotateKeyRequest(name string) *RotateKeyRequest {
	return &RotateKeyRequest{inner: &messages.RotateKeyRequest{Name: name}}
}

func (r *RotateKeyRequest) build() *messages.RotateKeyRequest { return r.inner }

// ── TransformKey ──────────────────────────────────────────────────────────────

// TransformKeyRequest builds a TransformKey request. Exactly one of
// WithScopeSpec or WithTemplateId must be called.
type TransformKeyRequest struct {
	keyName     string
	retainBytes bool
	scopeSpec   *types.ScopeSpecification
	templateID  string
	scope       scope.Scope
}

// NewTransformKeyRequest creates a TransformKeyRequest for the specified key name,
// and scope, ready to be used for transforming the key.
// Additional parameters for the transformation can be set using the available builder methods.
func NewTransformKeyRequest(name string, scope scope.Scope) *TransformKeyRequest {
	return &TransformKeyRequest{keyName: name, scope: scope}
}

func (r *TransformKeyRequest) WithRetainKeyBytes(retain bool) *TransformKeyRequest {
	r.retainBytes = retain
	return r
}

// WithScopeSpec sets the scope specification for the key to be transformed.
// Such specification behaves as a filter on the set of key templates considered for the transformation.
//
// Options available depends on the primitive associated with the scope. Options are not checked,
// meaning that it is possible to set signature-specific options (eg. non-malleability) on a non-signature scope,
// but such options will be ignored.
//
// Available options for all primitives:
//   - WithSecurityProperties: sets the security properties the key template must satisfy.
//   - WithAdditionalProperties: sets additional properties (eg. vendor-specific) to be sent with the request.
//
// Signature-specific options:
//   - WithNonMalleable: indicates that the signatures produced by the key should be non-malleable.
//   - WithDeterministic: indicates that the signatures produced by the key should be deterministic.
//
// AEAD-specific options:
//   - WithNonceMisuseResistance: indicates that the key should be resistant to nonce misuse.
//
// Key agreement-specific options:
//   - WithForwardSecrecy: indicates that the key should provide forward secrecy.
//
// KDF-specific options:
//   - WithMemoryHard: indicates that the key should be memory-hard.
func (r *TransformKeyRequest) WithScopeSpec(opts ...Option) *TransformKeyRequest {
	r.scopeSpec = buildScopeSpecification(r.scope, opts...)
	return r
}

// WithTemplateId sets the ID of the key template to use for transformation. If set,
// it will be used to select the algorithm template for the key after transformation.
// Cannot be used together with WithScopeSpec.
func (r *TransformKeyRequest) WithTemplateID(id string) *TransformKeyRequest {
	r.templateID = id
	return r
}

func (r *TransformKeyRequest) build() (*messages.TransformKeyRequest, error) {
	if r.templateID != "" && r.scopeSpec != nil {
		// TODO: Update once template ID is only optional
		return nil, fmt.Errorf("only one of template ID or scope specification can be set")
	}
	res := &messages.TransformKeyRequest{
		Name:           r.keyName,
		RetainKeyBytes: r.retainBytes,
	}
	if r.scopeSpec != nil {
		res.KeySpecification = &messages.TransformKeyRequest_ScopeSpec{
			ScopeSpec: r.scopeSpec,
		}
	} else if r.templateID != "" {
		res.KeySpecification = &messages.TransformKeyRequest_TemplateId{
			TemplateId: r.templateID,
		}
	} else {
		res.KeySpecification = &messages.TransformKeyRequest_ScopeSpec{
			ScopeSpec: buildScopeSpecification(r.scope),
		}
	}
	return res, nil
}

// ── UpdateKeyPolicy ───────────────────────────────────────────────────────────

type UpdateKeyPolicyRequest struct {
	inner *messages.UpdateKeyPolicyRequest
}

// NewUpdateKeyPolicyRequest creates an UpdateKeyPolicyRequest for the specified key name and new policy name,
// ready to be used for updating the key's policy.
func NewUpdateKeyPolicyRequest(name, newPolicy string) *UpdateKeyPolicyRequest {
	return &UpdateKeyPolicyRequest{inner: &messages.UpdateKeyPolicyRequest{Name: name, NewPolicy: newPolicy}}
}

func (r *UpdateKeyPolicyRequest) build() *messages.UpdateKeyPolicyRequest { return r.inner }

// ── MigrateKey ────────────────────────────────────────────────────────────────

// MigrateKeyRequest builds a MigrateKey request. Exactly one of
// WithTargetInstanceId or WithProviderTarget must be called.
type MigrateKeyRequest struct {
	keyName          string
	strategy         messages.MigrationStrategy
	targetInstanceID string
	providerID       string
	providerCfg      map[string]string
	templateID       string
	scopeSpec        *types.ScopeSpecification
}

// NewMigrateKeyRequest creates a MigrateKeyRequest for the specified key name and migration strategy,
// ready to be used for migrating the key.
// Additional parameters for the migration can be set using the available builder methods.
func NewMigrateKeyRequest(keyName string, strategy messages.MigrationStrategy) *MigrateKeyRequest {
	return &MigrateKeyRequest{keyName: keyName, strategy: strategy}
}

// Sets the target instance ID for the migration. Cannot be used together with WithProviderTarget.
func (r *MigrateKeyRequest) WithTargetInstanceID(id string) *MigrateKeyRequest {
	r.targetInstanceID = id
	return r
}

// WithProviderTarget sets the provider target for the migration, identified by its ID and configuration.
// Cannot be used together with WithTargetInstanceId.
func (r *MigrateKeyRequest) WithProviderTarget(providerID string, providerCfg map[string]string) *MigrateKeyRequest {
	r.providerID = providerID
	r.providerCfg = providerCfg
	return r
}

// WithScopeSpec sets the scope specification for the key to be migrated, that is used as a filter
// on the set of key templates considered for the migration.
// If set, algorithm will change during migration to match the scope specification.
// Cannot be used together with WithTemplateId.
//
// Options available depends on the primitive associated with the scope. Options are not checked,
// meaning that it is possible to set signature-specific options (eg. non-malleability) on a non-signature scope,
// but such options will be ignored.
//
// Available options for all primitives:
//   - WithSecurityProperties: sets the security properties the key template must satisfy.
//   - WithAdditionalProperties: sets additional properties (eg. vendor-specific) to be sent with the request.
//
// Signature-specific options:
//   - WithNonMalleable: indicates that the signatures produced by the key should be non-malleable.
//   - WithDeterministic: indicates that the signatures produced by the key should be deterministic.
//
// AEAD-specific options:
//   - WithNonceMisuseResistance: indicates that the key should be resistant to nonce misuse.
//
// Key agreement-specific options:
//   - WithForwardSecrecy: indicates that the key should provide forward secrecy.
//
// KDF-specific options:
//   - WithMemoryHard: indicates that the key should be memory-hard.
func (r *MigrateKeyRequest) WithScopeSpec(scope scope.Scope, opts ...Option) *MigrateKeyRequest {
	r.scopeSpec = buildScopeSpecification(scope, opts...)
	return r
}

// WithTemplateId sets the ID of the key template to use for migration. If set,
// the template will be used to select the algorithm template for the migrated key.
// Cannot be used together with WithScopeSpec.
func (r *MigrateKeyRequest) WithTemplateID(id string) *MigrateKeyRequest {
	r.templateID = id
	return r
}

func (r *MigrateKeyRequest) build() (*messages.MigrateKeyRequest, error) {
	if r.targetInstanceID != "" && r.providerID != "" {
		return nil, fmt.Errorf("only one of target instance ID or provider ID can be set")
	}
	if r.templateID != "" && r.scopeSpec != nil {
		// TODO: Update once template ID is only optional
		return nil, fmt.Errorf("only one of template ID or scope specification can be set")
	}
	res := &messages.MigrateKeyRequest{
		Name:     r.keyName,
		Strategy: r.strategy,
	}
	if r.targetInstanceID != "" {
		res.Target = &messages.MigrateKeyRequest_TargetInstanceId{
			TargetInstanceId: r.targetInstanceID,
		}
	} else if r.providerID != "" {
		res.Target = &messages.MigrateKeyRequest_ProviderTarget{
			ProviderTarget: &messages.ProviderTarget{
				ProviderId:    r.providerID,
				Configuration: r.providerCfg,
			},
		}
	} else {
		return nil, fmt.Errorf("one of target instance ID or provider ID must be set")
	}
	if r.scopeSpec != nil {
		res.KeySpecification = &messages.MigrateKeyRequest_ScopeSpec{
			ScopeSpec: r.scopeSpec,
		}
	} else if r.templateID != "" {
		res.KeySpecification = &messages.MigrateKeyRequest_TemplateId{
			TemplateId: r.templateID,
		}
	} else {
		res.KeySpecification = nil
	}
	return res, nil
}

// ── ValidateKeyOperation ──────────────────────────────────────────────────────

// ValidateKeyOperationRequest builds a ValidateKeyOperation request. Exactly one
// of WithTransformIntent or WithMigrateIntent must be called.
type ValidateKeyOperationRequest struct {
	inner *messages.ValidateKeyOperationRequest
}

// NewValidateTransformKeyRequest creates a ValidateKeyOperationRequest for validating a key transformation operation,
// based on the provided TransformKeyRequest.
func NewValidateTransformKeyRequest(transformReq *TransformKeyRequest) (*ValidateKeyOperationRequest, error) {
	if transformReq == nil {
		return nil, fmt.Errorf("transform request cannot be nil")
	}
	transformReqProto, err := transformReq.build()
	if err != nil {
		return nil, fmt.Errorf("failed to create a validate transform key request: %w", err)
	}
	transformIntent := &messages.ValidateTransformIntent{
		PreferRetainBytes: transformReqProto.RetainKeyBytes,
	}
	switch spec := transformReqProto.KeySpecification.(type) {
	case *messages.TransformKeyRequest_ScopeSpec:
		transformIntent.KeySpecification = &messages.ValidateTransformIntent_ScopeSpec{
			ScopeSpec: spec.ScopeSpec,
		}
	case *messages.TransformKeyRequest_TemplateId:
		transformIntent.KeySpecification = &messages.ValidateTransformIntent_TemplateId{
			TemplateId: spec.TemplateId,
		}
	default:
		return nil, fmt.Errorf("invalid key specification type in transform request")
	}

	return &ValidateKeyOperationRequest{
		inner: &messages.ValidateKeyOperationRequest{
			Name: transformReqProto.Name,
			Intent: &messages.ValidateKeyOperationRequest_Transform{
				Transform: transformIntent,
			},
		},
	}, nil
}

// NewValidateMigrateKeyRequest creates a ValidateKeyOperationRequest for validating a key migration operation,
// based on the provided MigrateKeyRequest.
func NewValidateMigrateKeyRequest(migrateReq *MigrateKeyRequest) (*ValidateKeyOperationRequest, error) {
	if migrateReq == nil {
		return nil, fmt.Errorf("migrate request cannot be nil")
	}
	migrateReqProto, err := migrateReq.build()
	if err != nil {
		return nil, fmt.Errorf("failed to create a validate migrate key request: %w", err)
	}
	migrateIntent := &messages.ValidateMigrateIntent{
		PreferredStrategy: migrateReqProto.Strategy,
	}
	switch target := migrateReqProto.Target.(type) {
	case *messages.MigrateKeyRequest_TargetInstanceId:
		migrateIntent.Target = &messages.ValidateMigrateIntent_TargetInstanceId{
			TargetInstanceId: target.TargetInstanceId,
		}
	case *messages.MigrateKeyRequest_ProviderTarget:
		migrateIntent.Target = &messages.ValidateMigrateIntent_TargetProviderId{
			TargetProviderId: target.ProviderTarget.ProviderId,
		}
	default:
		return nil, fmt.Errorf("invalid target type in migrate request")
	}

	return &ValidateKeyOperationRequest{
		inner: &messages.ValidateKeyOperationRequest{
			Name: migrateReqProto.Name,
			Intent: &messages.ValidateKeyOperationRequest_Migrate{
				Migrate: migrateIntent,
			},
		},
	}, nil
}

func (r *ValidateKeyOperationRequest) build() *messages.ValidateKeyOperationRequest { return r.inner }

// ── ExportKey ─────────────────────────────────────────────────────────────────

type ExportKeyRequest struct {
	inner *messages.ExportKeyRequest
}

// NewExportKeyRequest creates an ExportKeyRequest for the specified key name and format,
// ready to be used for exporting the key. If the format is KEY_FORMAT_WRAPPED, the wrapping key name
// must be set using WithWrappingKeyName.
func NewExportKeyRequest(name string, format types.KeyFormat) *ExportKeyRequest {
	return &ExportKeyRequest{inner: &messages.ExportKeyRequest{Name: name, Format: format}}
}

// WithWrappingKeyName is required when format is KEY_FORMAT_WRAPPED.
func (r *ExportKeyRequest) WithWrappingKeyName(keyName string) *ExportKeyRequest {
	r.inner.WrappingKeyName = keyName
	return r
}

func (r *ExportKeyRequest) build() (*messages.ExportKeyRequest, error) {
	if r.inner.Format == types.KeyFormat_KEY_FORMAT_WRAPPED && r.inner.WrappingKeyName == "" {
		return nil, fmt.Errorf("wrapping key name must be set when format is KEY_FORMAT_WRAPPED")
	}
	if r.inner.Format != types.KeyFormat_KEY_FORMAT_WRAPPED && r.inner.WrappingKeyName != "" {
		return nil, fmt.Errorf("wrapping key name should not be set when format is not KEY_FORMAT_WRAPPED")
	}
	return r.inner, nil
}

// ── ImportKey ─────────────────────────────────────────────────────────────────

// ImportKeyRequest builds an ImportKey request. Exactly one of WithScopeSpec or
// WithTemplateId must be called.
type ImportKeyRequest struct {
	scope      scope.Scope
	templateID string
	scopeSpec  *types.ScopeSpecification
	inner      *messages.ImportKeyRequest
}

// NewImportKeyRequest creates an ImportKeyRequest with the specified key name, policy name, scope, key material, and format,
// ready to be used for importing the key. If the format is KEY_FORMAT_WRAPPED, the unwrapping key name must be set using WithUnwrappingKeyName.
// Additional parameters for the import can be set using the available builder methods.
func NewImportKeyRequest(name, policyName string, scope scope.Scope, keyMaterial []byte, format types.KeyFormat) *ImportKeyRequest {
	return &ImportKeyRequest{
		inner: &messages.ImportKeyRequest{
			Name:        name,
			PolicyName:  policyName,
			KeyMaterial: keyMaterial,
			Format:      format,
		},
		scope:      scope,
		templateID: "",
		scopeSpec:  nil,
	}
}

// WithUnwrappingKeyName is required when format is KEY_FORMAT_WRAPPED.
func (r *ImportKeyRequest) WithUnwrappingKeyName(keyName string) *ImportKeyRequest {
	r.inner.UnwrappingKeyName = keyName
	return r
}

func (r *ImportKeyRequest) WithProviderID(id string) *ImportKeyRequest {
	r.inner.ProviderId = id
	return r
}

func (r *ImportKeyRequest) WithProviderConfiguration(cfg map[string]string) *ImportKeyRequest {
	r.inner.ProviderConfiguration = cfg
	return r
}

// WithScopeSpec sets the scope specification for the key to be imported.
// Such specification behaves as a filter on the set of key templates considered for the creation.
//
// Options available depends on the primitive associated with the scope. Options are not checked,
// meaning that it is possible to set signature-specific options (eg. non-malleability) on a non-signature scope,
// but such options will be ignored.
//
// Available options for all primitives:
//   - WithSecurityProperties: sets the security properties the key template must satisfy.
//   - WithAdditionalProperties: sets additional properties (eg. vendor-specific) to be sent with the request.
//
// Signature-specific options:
//   - WithNonMalleable: indicates that the signatures produced by the key should be non-malleable.
//   - WithDeterministic: indicates that the signatures produced by the key should be deterministic.
//
// AEAD-specific options:
//   - WithNonceMisuseResistance: indicates that the key should be resistant to nonce misuse.
//
// Key agreement-specific options:
//   - WithForwardSecrecy: indicates that the key should provide forward secrecy.
//
// KDF-specific options:
//   - WithMemoryHard: indicates that the key should be memory-hard.
func (r *ImportKeyRequest) WithScopeSpec(opts ...Option) *ImportKeyRequest {
	r.scopeSpec = buildScopeSpecification(r.scope, opts...)
	return r
}

// WithTemplateID sets the ID of the key template to use for the imported key material. If not set,
// a template will be automatically selected based on the scope and policy.
// Cannot be used together with WithScopeSpecification.
func (r *ImportKeyRequest) WithTemplateID(id string) *ImportKeyRequest {
	r.templateID = id
	return r
}

func (r *ImportKeyRequest) build() (*messages.ImportKeyRequest, error) {
	if r.templateID != "" && r.scopeSpec != nil {
		// TODO: Update once template ID is only optional
		return nil, fmt.Errorf("template ID and scope specification cannot be used together")
	}
	if r.inner.Format == types.KeyFormat_KEY_FORMAT_WRAPPED && r.inner.UnwrappingKeyName == "" {
		return nil, fmt.Errorf("unwrapping key name must be set when format is KEY_FORMAT_WRAPPED")
	}
	if r.inner.Format != types.KeyFormat_KEY_FORMAT_WRAPPED && r.inner.UnwrappingKeyName != "" {
		return nil, fmt.Errorf("unwrapping key name should not be set when format is not KEY_FORMAT_WRAPPED")
	}
	if r.scopeSpec != nil {
		r.inner.KeySpecification = &messages.ImportKeyRequest_ScopeSpec{
			ScopeSpec: r.scopeSpec,
		}
	} else if r.templateID != "" {
		r.inner.KeySpecification = &messages.ImportKeyRequest_TemplateId{
			TemplateId: r.templateID,
		}
	} else {
		r.inner.KeySpecification = &messages.ImportKeyRequest_ScopeSpec{
			ScopeSpec: buildScopeSpecification(r.scope),
		}
	}
	return r.inner, nil
}
