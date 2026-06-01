package keymanagement

import (
	"fmt"

	"github.ibm.com/citius/go-sdk/client/common"
	"github.ibm.com/citius/go-sdk/client/common/scope"
	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/types"
)

// ── Helpers ────────────────────────────────────────────────────────────────

func buildProtoScopeSpec(s scope.Scope, securityProps *common.SecurityProperties, primitiveProps common.PrimitiveSpecificProperties,
	additionalProps map[string]string) (*types.ScopeSpecification, error) {
	scopeSpec, err := common.NewScopeSpecification(s, securityProps, primitiveProps, additionalProps)
	if err != nil {
		return nil, fmt.Errorf("error building scope specification: %w", err)
	}
	if scopeSpec == nil {
		return nil, fmt.Errorf("scope specification is nil")
	}
	protoSpec, err := scopeSpec.ToProto()
	if err != nil {
		return nil, err
	}
	return protoSpec, nil
}

// ── CreateKey ────────────────────────────────────────────────────────────────

// createKeyRequest builds a CreateKey request. Exactly one of WithScopeSpec or
// WithTemplateId must be called before passing this to Client.CreateKey.
type CreateKeyRequest struct {
	keyName         string
	policyName      string
	scope           scope.Scope
	templateID      string
	providerReqs    *common.ProviderRequirements
	providerID      string
	providerCfg     map[string]string
	securityProps   *common.SecurityProperties
	primitiveProps  common.PrimitiveSpecificProperties
	additionalProps map[string]string
}

// Creates a [CreateKeyRequest] with the required parameters: keyName, policyName, and scope,
// ready for use. Additional optional parameters can be set using the available builder methods.
func NewCreateKeyRequest(keyName, policyName string, scope scope.Scope) *CreateKeyRequest {
	return &CreateKeyRequest{
		keyName:         keyName,
		policyName:      policyName,
		scope:           scope,
		templateID:      "",
		providerReqs:    nil,
		providerID:      "",
		providerCfg:     nil,
		securityProps:   nil,
		primitiveProps:  nil,
		additionalProps: nil,
	}
}

// WithTemplateID sets the ID of the key template to use for key creation. If not set,
// a template will be automatically selected based on the scope and policy.
// Cannot be used together with properties-related options (WithSecurityProperties,
// WithPrimitiveSpecificProperties, WithAdditionalProperties).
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

// WithSecurityProperties sets the security properties that the key template must satisfy.
// Such properties behave as a filter on the set of templates considered for the key.
// Cannot be used together with WithTemplateID.
func (r *CreateKeyRequest) WithSecurityProperties(props *common.SecurityProperties) *CreateKeyRequest {
	r.securityProps = props
	return r
}

// WithPrimitiveSpecificProperties sets the primitive-specific properties that the key template must satisfy.
// Such properties depend on the primitive associated with the scope.
// Similarly to [WithSecurityProperties], these behave as a filter on the set of templates considered for the key.
func (r *CreateKeyRequest) WithPrimitiveSpecificProperties(props common.PrimitiveSpecificProperties) *CreateKeyRequest {
	r.primitiveProps = props
	return r
}

// WithAdditionalProperties sets additional properties (eg. vendor-specific) that the key template must satisfy.
// Similarly to [WithSecurityProperties], these behave as a filter on the set of templates considered for the key.
func (r *CreateKeyRequest) WithAdditionalProperties(props map[string]string) *CreateKeyRequest {
	r.additionalProps = props
	return r
}

func (r *CreateKeyRequest) build() (*messages.CreateKeyRequest, error) {
	scopeSpecSet := r.securityProps != nil || r.primitiveProps != nil || r.additionalProps != nil
	// TODO: Update once template ID is only optional
	if r.templateID != "" && scopeSpecSet {
		return nil, fmt.Errorf("only one of template ID or scope specification can be set")
	}
	var providerReqs *types.ProviderRequirements
	if r.providerReqs != nil {
		providerReqs = r.providerReqs.ToProto()
	}
	res := &messages.CreateKeyRequest{
		Name:                  r.keyName,
		Policy:                r.policyName,
		ProviderId:            r.providerID,
		ProviderConfiguration: r.providerCfg,
		ProviderRequirements:  providerReqs,
	}
	if r.templateID != "" {
		res.KeySpecification = &messages.CreateKeyRequest_TemplateId{
			TemplateId: r.templateID,
		}
	} else {
		// building scope specification works with nil properties, in case they are not set and
		// only the scope is set
		protoSpec, err := buildProtoScopeSpec(r.scope, r.securityProps, r.primitiveProps, r.additionalProps)
		if err != nil {
			return nil, fmt.Errorf("error when converting request to proto: %w", err)
		}
		res.KeySpecification = &messages.CreateKeyRequest_ScopeSpec{
			ScopeSpec: protoSpec,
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
	scope           *scope.Scope
	securityProps   *common.SecurityProperties
	additionalProps map[string]string
	primitiveProps  common.PrimitiveSpecificProperties
	policyName      string
	lifecycleState  types.KeyLifecycleState
	providerID      string
	pageSize        int32
	pageToken       string
}

// NewListKeysRequest creates a ListKeysRequest with no filters, ready to be used for listing all keys.
// Optional filters can be set using the available builder methods.
func NewListKeysRequest() *ListKeysRequest {
	return &ListKeysRequest{}
}

// WithScope sets the scope for listing keys, that is used as a filter on the set of keys to be returned: only keys
// matching the specified scope will be returned.
func (r *ListKeysRequest) WithScope(s scope.Scope) *ListKeysRequest {
	scopePtr := new(scope.Scope)
	*scopePtr = s
	r.scope = scopePtr
	return r
}

// WithSecurityProperties sets the security properties to be used as a filter for listing keys: only keys
// satisfying the specified security properties will be returned.
// Requires scope option to be set.
func (r *ListKeysRequest) WithSecurityProperties(props *common.SecurityProperties) *ListKeysRequest {
	r.securityProps = props
	return r
}

// WithAdditionalProperties sets additional properties (eg. vendor-specific) to be used as a filter for listing keys:
// only keys satisfying the specified additional properties will be returned.
// Requires scope option to be set.
func (r *ListKeysRequest) WithAdditionalProperties(props map[string]string) *ListKeysRequest {
	r.additionalProps = props
	return r
}

// WithPrimitiveSpecificProperties sets the primitive-specific properties to be used as a filter for listing keys:
// only keys satisfying the specified primitive-specific properties will be returned. Such properties depend on the
// primitive associated with the scope.
// Requires scope option to be set.
func (r *ListKeysRequest) WithPrimitiveSpecificProperties(props common.PrimitiveSpecificProperties) *ListKeysRequest {
	r.primitiveProps = props
	return r
}

// WithProviderId sets the provider ID to be used as a filter for listing keys.
// Only keys associated with the specified provider will be returned.
func (r *ListKeysRequest) WithProviderID(id string) *ListKeysRequest {
	r.providerID = id
	return r
}

// WithPolicy sets the policy name to be used as a filter for listing keys.
// Only keys associated with the specified policy will be returned.
func (r *ListKeysRequest) WithPolicy(policy string) *ListKeysRequest {
	r.policyName = policy
	return r
}

// WithLifecycleState sets the lifecycle state to be used as a filter for listing keys.
// Only keys in the specified lifecycle state will be returned.
func (r *ListKeysRequest) WithLifecycleState(state types.KeyLifecycleState) *ListKeysRequest {
	r.lifecycleState = state
	return r
}

// WithPageSize sets the page size for paginated listing of keys.
func (r *ListKeysRequest) WithPageSize(size int32) *ListKeysRequest {
	r.pageSize = size
	return r
}

// WithPageToken sets the page token for paginated listing of keys.
func (r *ListKeysRequest) WithPageToken(token string) *ListKeysRequest {
	r.pageToken = token
	return r
}

func (r *ListKeysRequest) build() (*messages.ListKeysRequest, error) {
	scopeSpecSet := r.securityProps != nil || r.additionalProps != nil || r.primitiveProps != nil
	if r.scope == nil && scopeSpecSet {
		return nil, fmt.Errorf("scope must be set when using security, primitive-specific, or additional properties options")
	}
	res := &messages.ListKeysRequest{
		ScopeSpec:      nil,
		ProviderId:     r.providerID,
		Policy:         r.policyName,
		LifecycleState: r.lifecycleState,
		PageSize:       r.pageSize,
		PageToken:      r.pageToken,
	}
	if r.scope != nil {
		protoSpec, err := buildProtoScopeSpec(*r.scope, r.securityProps, r.primitiveProps, r.additionalProps)
		if err != nil {
			return nil, fmt.Errorf("error when converting request to proto: %w", err)
		}
		res.ScopeSpec = protoSpec
	}
	return res, nil
}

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
	keyName         string
	retainBytes     bool
	securityProps   *common.SecurityProperties
	primitiveProps  common.PrimitiveSpecificProperties
	additionalProps map[string]string
	templateID      string
	scope           scope.Scope
}

// NewTransformKeyRequest creates a TransformKeyRequest for the specified key name,
// and scope, ready to be used for transforming the key.
// Additional parameters for the transformation can be set using the available builder methods.
func NewTransformKeyRequest(name string, scope scope.Scope) *TransformKeyRequest {
	return &TransformKeyRequest{
		keyName:         name,
		scope:           scope,
		securityProps:   nil,
		primitiveProps:  nil,
		additionalProps: nil,
	}
}

func (r *TransformKeyRequest) WithRetainKeyBytes(retain bool) *TransformKeyRequest {
	r.retainBytes = retain
	return r
}

// WithSecurityProperties sets the security properties that the key template must satisfy.
// Such properties behave as a filter on the set of templates considered for the key.
// Cannot be used together with WithTemplateID.
func (r *TransformKeyRequest) WithSecurityProperties(props *common.SecurityProperties) *TransformKeyRequest {
	r.securityProps = props
	return r
}

// WithPrimitiveSpecificProperties sets the primitive-specific properties that the key template must satisfy.
// Such properties depend on the primitive associated with the scope.
// Similarly to [WithSecurityProperties], these behave as a filter on the set of templates considered for the key.
func (r *TransformKeyRequest) WithPrimitiveSpecificProperties(props common.PrimitiveSpecificProperties) *TransformKeyRequest {
	r.primitiveProps = props
	return r
}

// WithAdditionalProperties sets additional properties (eg. vendor-specific) that the key template must satisfy.
// Similarly to [WithSecurityProperties], these behave as a filter on the set of templates considered for the key.
func (r *TransformKeyRequest) WithAdditionalProperties(props map[string]string) *TransformKeyRequest {
	r.additionalProps = props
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
	scopeSpecSet := r.securityProps != nil || r.primitiveProps != nil || r.additionalProps != nil
	// TODO: Update once template ID is only optional
	if r.templateID != "" && scopeSpecSet {
		return nil, fmt.Errorf("only one of template ID or scope specification can be set")
	}
	res := &messages.TransformKeyRequest{
		Name:           r.keyName,
		RetainKeyBytes: r.retainBytes,
	}
	if r.templateID != "" {
		res.KeySpecification = &messages.TransformKeyRequest_TemplateId{
			TemplateId: r.templateID,
		}
	} else {
		// building scope specification works with nil properties, in case they are not set and
		// only the scope is set
		protoSpec, err := buildProtoScopeSpec(r.scope, r.securityProps, r.primitiveProps, r.additionalProps)
		if err != nil {
			return nil, fmt.Errorf("error when converting request to proto: %w", err)
		}
		res.KeySpecification = &messages.TransformKeyRequest_ScopeSpec{
			ScopeSpec: protoSpec,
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
	scope            *scope.Scope
	securityProps    *common.SecurityProperties
	primitiveProps   common.PrimitiveSpecificProperties
	additionalProps  map[string]string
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

// WithScope sets the scope for listing keys, that is used as a filter on the set of keys to be returned: only keys
// matching the specified scope will be returned.
func (r *MigrateKeyRequest) WithScope(s scope.Scope) *MigrateKeyRequest {
	scopePtr := new(scope.Scope)
	*scopePtr = s
	r.scope = scopePtr
	return r
}

// WithSecurityProperties sets the security properties to be used as a filter for listing keys: only keys
// satisfying the specified security properties will be returned.
// Requires scope option to be set.
func (r *MigrateKeyRequest) WithSecurityProperties(props *common.SecurityProperties) *MigrateKeyRequest {
	r.securityProps = props
	return r
}

// WithAdditionalProperties sets additional properties (eg. vendor-specific) to be used as a filter for listing keys:
// only keys satisfying the specified additional properties will be returned.
// Requires scope option to be set.
func (r *MigrateKeyRequest) WithAdditionalProperties(props map[string]string) *MigrateKeyRequest {
	r.additionalProps = props
	return r
}

// WithPrimitiveSpecificProperties sets the primitive-specific properties to be used as a filter for listing keys:
// only keys satisfying the specified primitive-specific properties will be returned. Such properties depend on the
// primitive associated with the scope.
// Requires scope option to be set.
func (r *MigrateKeyRequest) WithPrimitiveSpecificProperties(props common.PrimitiveSpecificProperties) *MigrateKeyRequest {
	r.primitiveProps = props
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
	scopeSpecSet := r.securityProps != nil || r.additionalProps != nil || r.primitiveProps != nil
	if r.scope == nil && scopeSpecSet {
		return nil, fmt.Errorf("scope must be set when using security, primitive-specific, or additional properties options")
	}
	if r.scope != nil && r.templateID != "" {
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

	if r.scope != nil {
		protoSpec, err := buildProtoScopeSpec(*r.scope, r.securityProps, r.primitiveProps, r.additionalProps)
		if err != nil {
			return nil, fmt.Errorf("error when converting request to proto: %w", err)
		}
		res.KeySpecification = &messages.MigrateKeyRequest_ScopeSpec{
			ScopeSpec: protoSpec,
		}
	} else if r.templateID != "" {
		res.KeySpecification = &messages.MigrateKeyRequest_TemplateId{
			TemplateId: r.templateID,
		}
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
	scope           scope.Scope
	templateID      string
	securityProps   *common.SecurityProperties
	primitiveProps  common.PrimitiveSpecificProperties
	additionalProps map[string]string
	inner           *messages.ImportKeyRequest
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
		scope:           scope,
		templateID:      "",
		securityProps:   nil,
		primitiveProps:  nil,
		additionalProps: nil,
	}
}

// WithUnwrappingKeyName is required when format is KEY_FORMAT_WRAPPED.
func (r *ImportKeyRequest) WithUnwrappingKeyName(keyName string) *ImportKeyRequest {
	r.inner.UnwrappingKeyName = keyName
	return r
}

// WithProviderID sets the ID of the provider in which the key material is imported.
func (r *ImportKeyRequest) WithProviderID(id string) *ImportKeyRequest {
	r.inner.ProviderId = id
	return r
}

// WithProviderConfiguration sets provider-specific configuration parameters for the provider
// in which the key material is imported.
func (r *ImportKeyRequest) WithProviderConfiguration(cfg map[string]string) *ImportKeyRequest {
	r.inner.ProviderConfiguration = cfg
	return r
}

// WithSecurityProperties sets the security properties that the key template must satisfy.
// Such properties behave as a filter on the set of templates considered for the key.
// Cannot be used together with WithTemplateID.
func (r *ImportKeyRequest) WithSecurityProperties(props *common.SecurityProperties) *ImportKeyRequest {
	r.securityProps = props
	return r
}

// WithPrimitiveSpecificProperties sets the primitive-specific properties that the key template must satisfy.
// Such properties depend on the primitive associated with the scope.
// Similarly to [WithSecurityProperties], these behave as a filter on the set of templates considered for the key.
func (r *ImportKeyRequest) WithPrimitiveSpecificProperties(props common.PrimitiveSpecificProperties) *ImportKeyRequest {
	r.primitiveProps = props
	return r
}

// WithAdditionalProperties sets additional properties (eg. vendor-specific) that the key template must satisfy.
// Similarly to [WithSecurityProperties], these behave as a filter on the set of templates considered for the key.
func (r *ImportKeyRequest) WithAdditionalProperties(props map[string]string) *ImportKeyRequest {
	r.additionalProps = props
	return r
}

// WithTemplateID sets the ID of the key template to use for the imported key material. If not set,
// a template will be automatically selected based on the scope and policy.
// Cannot be used together with properties-related options (WithSecurityProperties,
// WithPrimitiveSpecificProperties, WithAdditionalProperties).
func (r *ImportKeyRequest) WithTemplateID(id string) *ImportKeyRequest {
	r.templateID = id
	return r
}

func (r *ImportKeyRequest) build() (*messages.ImportKeyRequest, error) {
	scopeSpecSet := r.securityProps != nil || r.primitiveProps != nil || r.additionalProps != nil
	// TODO: Update once template ID is only optional
	if r.templateID != "" && scopeSpecSet {
		return nil, fmt.Errorf("only one of template ID or scope specification can be set")
	}
	if r.inner.Format == types.KeyFormat_KEY_FORMAT_WRAPPED && r.inner.UnwrappingKeyName == "" {
		return nil, fmt.Errorf("unwrapping key name must be set when format is KEY_FORMAT_WRAPPED")
	}
	if r.inner.Format != types.KeyFormat_KEY_FORMAT_WRAPPED && r.inner.UnwrappingKeyName != "" {
		return nil, fmt.Errorf("unwrapping key name should not be set when format is not KEY_FORMAT_WRAPPED")
	}
	if r.templateID != "" {
		r.inner.KeySpecification = &messages.ImportKeyRequest_TemplateId{
			TemplateId: r.templateID,
		}
	} else {
		// building scope specification works with nil properties, in case they are not set and
		// only the scope is set
		protoSpec, err := buildProtoScopeSpec(r.scope, r.securityProps, r.primitiveProps, r.additionalProps)
		if err != nil {
			return nil, fmt.Errorf("error when converting request to proto: %w", err)
		}
		r.inner.KeySpecification = &messages.ImportKeyRequest_ScopeSpec{
			ScopeSpec: protoSpec,
		}
	}
	return r.inner, nil
}
