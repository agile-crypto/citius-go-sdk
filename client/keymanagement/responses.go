package keymanagement

import (
	"fmt"
	"time"

	"github.ibm.com/citius/go-sdk/client/common"
	"github.ibm.com/citius/go-sdk/gen/go/api/messages"
	"github.ibm.com/citius/go-sdk/gen/go/api/types"
)

// ImplementationProperties wraps the proto ImplementationProperties with no external proto dependencies.
type ImplementationProperties struct {
	inner *types.ImplementationProperties
}

func implementationPropertiesFromProto(p *types.ImplementationProperties) *ImplementationProperties {
	if p == nil {
		return nil
	}
	return &ImplementationProperties{inner: p}
}

func (p *ImplementationProperties) ImplementationLanguage() string {
	return p.inner.ImplementationLanguage
}

func (p *ImplementationProperties) VerificationFramework() string {
	return p.inner.VerificationFramework
}

func (p *ImplementationProperties) FormallyVerified() (bool, bool) {
	if p.inner.FormallyVerified == nil {
		return false, false
	}
	return *p.inner.FormallyVerified, true
}

func (p *ImplementationProperties) MemorySafeLanguage() (bool, bool) {
	if p.inner.MemorySafeLanguage == nil {
		return false, false
	}
	return *p.inner.MemorySafeLanguage, true
}

func (p *ImplementationProperties) CommonCriteriaCertified() (bool, bool) {
	if p.inner.CommonCriteriaCertified == nil {
		return false, false
	}
	return *p.inner.CommonCriteriaCertified, true
}

type PublicKeyInfo struct {
	KeyBytes []byte
	Format   types.KeyFormat
}

// KeyMetadata wraps the proto KeyMetadata with no external proto dependencies.
type KeyMetadata struct {
	Name             string
	TemplateId       string
	ScopeSpec        *common.ScopeSpecification
	Provider         string
	Version          uint32
	CreatedTime      time.Time
	UpdatedTime      time.Time
	Policy           string
	ProviderMetadata map[string]string
	TemplateInfo     *common.TemplateInfo
	// Implementation properties of the provider (denormalized for convenience)
	ImplementationProperties *types.ImplementationProperties
	// Whether the key material can be extracted from its provider.
	// False for non-extractable HSM keys.
	// Determines feasibility of EXTRACT_AND_IMPORT migration strategy.
	Extractable bool
	// Lifecycle state of the key (NIST SP 800-57, KMIP state machine).
	LifecycleState types.KeyLifecycleState
	PublicKeyInfo  *PublicKeyInfo
}

func keyMetadataFromProto(m *messages.KeyMetadata) (*KeyMetadata, error) {
	if m == nil {
		return nil, nil
	}
	scopeSpec, err := common.ScopeSpecificationFromProto(m.ScopeSpec)
	if err != nil {
		return nil, fmt.Errorf("failed to convert KeyMetadata from proto: %w", err)
	}
	templateInfo, err := common.TemplateInfoFromProto(m.TemplateInfo)
	if err != nil {
		return nil, fmt.Errorf("failed to convert KeyMetadata from proto: %w", err)
	}
	createdTime := time.Time{}
	if m.CreatedTime != nil {
		createdTime = m.CreatedTime.AsTime()
	}
	updatedTime := time.Time{}
	if m.UpdatedTime != nil {
		updatedTime = m.UpdatedTime.AsTime()
	}
	var publicKeyInfo *PublicKeyInfo
	if len(m.PublicKeyBytes) > 0 {
		if m.PublicKeyFormat == nil {
			return nil, fmt.Errorf("failed to convert KeyMetadata from proto: missing format to interpret public key bytes")
		}
		publicKeyInfo = &PublicKeyInfo{
			KeyBytes: m.PublicKeyBytes,
			Format:   *m.PublicKeyFormat,
		}
	}

	return &KeyMetadata{
		Name:                     m.Name,
		TemplateId:               m.TemplateId,
		ScopeSpec:                scopeSpec,
		Provider:                 m.Provider,
		Version:                  m.Version,
		CreatedTime:              createdTime,
		UpdatedTime:              updatedTime,
		Policy:                   m.Policy,
		ProviderMetadata:         m.ProviderMetadata,
		TemplateInfo:             templateInfo,
		ImplementationProperties: m.ImplementationProperties,
		Extractable:              m.Extractable,
		LifecycleState:           m.LifecycleState,
		PublicKeyInfo:            publicKeyInfo,
	}, nil
}

// ArchivedKeyInfo wraps the proto ArchivedKeyInfo with no external proto dependencies.
type ArchivedKeyInfo struct {
	inner *messages.ArchivedKeyInfo
}

func archivedKeyInfoFromProto(a *messages.ArchivedKeyInfo) *ArchivedKeyInfo {
	if a == nil {
		return nil
	}
	return &ArchivedKeyInfo{inner: a}
}

func (a *ArchivedKeyInfo) ArchivedKeyName() string { return a.inner.ArchivedKeyName }
func (a *ArchivedKeyInfo) ProviderId() string      { return a.inner.ProviderId }

func (a *ArchivedKeyInfo) AllowedOperations() []common.CryptoOperation {
	ops := make([]common.CryptoOperation, len(a.inner.AllowedOperations))
	for i, op := range a.inner.AllowedOperations {
		ops[i] = common.CryptoOperationFromProto(op)
	}
	return ops
}

func (a *ArchivedKeyInfo) ExpirationTime() (time.Time, bool) {
	if a.inner.ExpirationTime == nil {
		return time.Time{}, false
	}
	return a.inner.ExpirationTime.AsTime(), true
}

// MigrationResult wraps the proto MigrationResult with no external proto dependencies.
type MigrationResult struct {
	inner *messages.MigrationResult
}

func migrationResultFromProto(r *messages.MigrationResult) *MigrationResult {
	if r == nil {
		return nil
	}
	return &MigrationResult{inner: r}
}

func (r *MigrationResult) StrategyUsed() messages.MigrationStrategy {
	return r.inner.StrategyUsed
}
func (r *MigrationResult) KeyBytesPreserved() bool  { return r.inner.KeyBytesPreserved }
func (r *MigrationResult) SourceProviderId() string { return r.inner.SourceProviderId }
func (r *MigrationResult) SourceInstanceId() string { return r.inner.SourceInstanceId }
func (r *MigrationResult) TargetProviderId() string { return r.inner.TargetProviderId }
func (r *MigrationResult) TargetInstanceId() string { return r.inner.TargetInstanceId }
func (r *MigrationResult) WrappingKeyName() string  { return r.inner.WrappingKeyName }

func (r *MigrationResult) TargetImplementation() *ImplementationProperties {
	return implementationPropertiesFromProto(r.inner.TargetImplementation)
}

// StrategyOption wraps the proto StrategyOption with no external proto dependencies.
type StrategyOption struct {
	inner *messages.StrategyOption
}

func strategyOptionFromProto(s *messages.StrategyOption) *StrategyOption {
	if s == nil {
		return nil
	}
	return &StrategyOption{inner: s}
}

func (s *StrategyOption) Strategy() messages.MigrationStrategy {
	return s.inner.Strategy
}
func (s *StrategyOption) Feasible() bool              { return s.inner.Feasible }
func (s *StrategyOption) InfeasibilityReason() string { return s.inner.InfeasibilityReason }
func (s *StrategyOption) SecurityNotes() []string     { return s.inner.SecurityNotes }
func (s *StrategyOption) ComplexityLevel() int32      { return s.inner.ComplexityLevel }

// ── Response types ────────────────────────────────────────────────────────────

// CreateKeyResponse wraps the proto CreateKeyResponse with no external proto dependencies.
type CreateKeyResponse struct {
	Success                  bool
	Message                  string
	KeyMetadata              *KeyMetadata
	ImplementationProperties *types.ImplementationProperties
}

func createKeyResponseFromProto(r *messages.CreateKeyResponse) (*CreateKeyResponse, error) {
	if r == nil {
		return nil, nil
	}
	keyMetadata, err := keyMetadataFromProto(r.KeyMetadata)
	if err != nil {
		return nil, fmt.Errorf("failed to convert CreateKeyResponse from proto: %w", err)
	}
	return &CreateKeyResponse{
		Success:                  r.Success,
		Message:                  r.Message,
		KeyMetadata:              keyMetadata,
		ImplementationProperties: r.ImplementationProperties,
	}, nil
}

// ReadKeyResponse wraps the proto ReadKeyResponse with no external proto dependencies.
type ReadKeyResponse struct {
	KeyMetadata *KeyMetadata
}

func readKeyResponseFromProto(r *messages.ReadKeyResponse) (*ReadKeyResponse, error) {
	keyMetadata, err := keyMetadataFromProto(r.KeyMetadata)
	if err != nil {
		return nil, fmt.Errorf("failed to convert ReadKeyResponse from proto: %w", err)
	}
	return &ReadKeyResponse{KeyMetadata: keyMetadata}, nil
}

// ListKeysResponse wraps the proto ListKeysResponse with no external proto dependencies.
type ListKeysResponse struct {
	Keys          []*KeyMetadata
	NextPageToken string
}

func listKeysResponseFromProto(r *messages.ListKeysResponse) (*ListKeysResponse, error) {
	keys := make([]*KeyMetadata, len(r.Keys))
	for i, k := range r.Keys {
		keyMetadata, err := keyMetadataFromProto(k)
		if err != nil {
			return nil, fmt.Errorf("failed to convert ListKeysResponse from proto: %w", err)
		}
		keys[i] = keyMetadata
	}
	return &ListKeysResponse{
		Keys:          keys,
		NextPageToken: r.NextPageToken,
	}, nil
}

// DeleteKeyResponse wraps the proto DeleteKeyResponse with no external proto dependencies.
type DeleteKeyResponse struct {
	Success bool
	Message string
}

func deleteKeyResponseFromProto(r *messages.DeleteKeyResponse) *DeleteKeyResponse {
	if r == nil {
		return nil
	}
	return &DeleteKeyResponse{
		Success: r.Success,
		Message: r.Message,
	}
}

// RotateKeyResponse wraps the proto RotateKeyResponse with no external proto dependencies.
type RotateKeyResponse struct {
	Success        bool
	Message        string
	NewKeyMetadata *KeyMetadata
}

func rotateKeyResponseFromProto(r *messages.RotateKeyResponse) (*RotateKeyResponse, error) {
	if r == nil {
		return nil, nil
	}
	keyMetadata, err := keyMetadataFromProto(r.NewKeyMetadata)
	if err != nil {
		return nil, fmt.Errorf("failed to convert RotateKeyResponse from proto: %w", err)
	}
	return &RotateKeyResponse{
		Success:        r.Success,
		Message:        r.Message,
		NewKeyMetadata: keyMetadata,
	}, nil
}

// TransformKeyResponse wraps the proto TransformKeyResponse with no external proto dependencies.
type TransformKeyResponse struct {
	Success        bool
	Message        string
	NewKeyMetadata *KeyMetadata
}

func transformKeyResponseFromProto(r *messages.TransformKeyResponse) (*TransformKeyResponse, error) {
	if r == nil {
		return nil, nil
	}
	keyMetadata, err := keyMetadataFromProto(r.KeyMetadata)
	if err != nil {
		return nil, fmt.Errorf("failed to convert TransformKeyResponse from proto: %w", err)
	}
	return &TransformKeyResponse{
		Success:        r.Success,
		Message:        r.Message,
		NewKeyMetadata: keyMetadata,
	}, nil
}

// UpdateKeyPolicyResponse wraps the proto UpdateKeyPolicyResponse with no external proto dependencies.
type UpdateKeyPolicyResponse struct {
	Success     bool
	Message     string
	KeyMetadata *KeyMetadata
}

func updateKeyPolicyResponseFromProto(r *messages.UpdateKeyPolicyResponse) (*UpdateKeyPolicyResponse, error) {
	if r == nil {
		return nil, nil
	}
	keyMetadata, err := keyMetadataFromProto(r.KeyMetadata)
	if err != nil {
		return nil, fmt.Errorf("failed to convert UpdateKeyPolicyResponse from proto: %w", err)
	}
	return &UpdateKeyPolicyResponse{
		Success:     r.Success,
		Message:     r.Message,
		KeyMetadata: keyMetadata,
	}, nil
}

// MigrateKeyResponse wraps the proto MigrateKeyResponse with no external proto dependencies.
type MigrateKeyResponse struct {
	Success         bool
	Message         string
	KeyMetadata     *KeyMetadata
	ArchivedKeyInfo *ArchivedKeyInfo
	Result          *MigrationResult
}

func migrateKeyResponseFromProto(r *messages.MigrateKeyResponse) (*MigrateKeyResponse, error) {
	if r == nil {
		return nil, nil
	}
	keyMetadata, err := keyMetadataFromProto(r.KeyMetadata)
	if err != nil {
		return nil, fmt.Errorf("failed to convert MigrateKeyResponse from proto: %w", err)
	}
	archivedKeyInfo := archivedKeyInfoFromProto(r.ArchivedKeyInfo)
	migrationResult := migrationResultFromProto(r.Result)
	return &MigrateKeyResponse{
		Success:         r.Success,
		Message:         r.Message,
		KeyMetadata:     keyMetadata,
		ArchivedKeyInfo: archivedKeyInfo,
		Result:          migrationResult,
	}, nil
}

// ValidateKeyOperationResponse wraps the proto ValidateKeyOperationResponse with no external proto dependencies.
type ValidateKeyOperationResponse struct {
	Options              []*StrategyOption
	RecommendedStrategy  messages.MigrationStrategy
	RecommendationReason string
}

func validateKeyOperationResponseFromProto(r *messages.ValidateKeyOperationResponse) (*ValidateKeyOperationResponse, error) {
	if r == nil {
		return nil, nil
	}
	options := make([]*StrategyOption, len(r.Options))
	for i, o := range r.Options {
		option := strategyOptionFromProto(o)
		options[i] = option
	}
	return &ValidateKeyOperationResponse{
		Options:              options,
		RecommendedStrategy:  r.RecommendedStrategy,
		RecommendationReason: r.RecommendationReason,
	}, nil
}

// ExportKeyResponse wraps the proto ExportKeyResponse with no external proto dependencies.
type ExportKeyResponse struct {
	KeyMaterial []byte
	Format      types.KeyFormat
	KeyMetadata *KeyMetadata
}

func exportKeyResponseFromProto(r *messages.ExportKeyResponse) (*ExportKeyResponse, error) {
	if r == nil {
		return nil, nil
	}
	keyMetadata, err := keyMetadataFromProto(r.KeyMetadata)
	if err != nil {
		return nil, fmt.Errorf("failed to convert ExportKeyResponse from proto: %w", err)
	}
	return &ExportKeyResponse{
		KeyMaterial: r.KeyMaterial,
		Format:      r.Format,
		KeyMetadata: keyMetadata,
	}, nil
}

// ImportKeyResponse wraps the proto ImportKeyResponse with no external proto dependencies.
type ImportKeyResponse struct {
	Success     bool
	Message     string
	KeyMetadata *KeyMetadata
}

func importKeyResponseFromProto(r *messages.ImportKeyResponse) (*ImportKeyResponse, error) {
	if r == nil {
		return nil, nil
	}
	keyMetadata, err := keyMetadataFromProto(r.KeyMetadata)
	if err != nil {
		return nil, fmt.Errorf("failed to convert ImportKeyResponse from proto: %w", err)
	}
	return &ImportKeyResponse{
		Success:     r.Success,
		Message:     r.Message,
		KeyMetadata: keyMetadata,
	}, nil
}
