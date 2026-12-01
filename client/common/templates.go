package common

import (
	"fmt"

	"github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-go-sdk/client/common/scope"
)

type ScopedCapabilities struct {
	Scope                scope.Scope
	SecurityProperties   *SecurityProperties
	AdditionalProperties map[string]string
	PrimitiveProperties  PrimitiveSpecificProperties
	Operations           []CryptoOperation
	securityGuarantees   *types.SecurityGuarantees // no wrapper for security guarantees for now
}

func (s *ScopedCapabilities) ToProto() (*types.ScopedCapabilities, error) {
	if s == nil {
		return nil, nil
	}
	scopeSpec, err := NewScopeSpecification(s.Scope, s.SecurityProperties, s.PrimitiveProperties, s.AdditionalProperties)
	if err != nil {
		return nil, fmt.Errorf("failed to convert to proto: %w", err)
	}
	protoSpec, err := scopeSpec.ToProto()
	if err != nil {
		return nil, fmt.Errorf("failed to convert to proto: %w", err)
	}
	ops := make([]types.CryptoOperation, len(s.Operations))
	for i, op := range s.Operations {
		ops[i] = op.ToProto()
	}
	return &types.ScopedCapabilities{
		Scope:              protoSpec,
		Operations:         ops,
		SecurityGuarantees: s.securityGuarantees,
	}, nil
}

func scopedCapabilitiesFromProto(s *types.ScopedCapabilities) (*ScopedCapabilities, error) {
	if s == nil {
		return nil, nil
	}
	scopeSpec, err := ScopeSpecificationFromProto(s.Scope)
	if err != nil {
		return nil, fmt.Errorf("failed to convert from proto: %w", err)
	}
	ops := make([]CryptoOperation, len(s.Operations))
	for i, op := range s.Operations {
		ops[i] = CryptoOperation(op)
	}
	return &ScopedCapabilities{
		Scope:                scopeSpec.Scope,
		SecurityProperties:   scopeSpec.SecurityProps,
		PrimitiveProperties:  scopeSpec.PrimitiveSpecificProps,
		AdditionalProperties: scopeSpec.AdditionalProps,
		Operations:           ops,
		securityGuarantees:   s.SecurityGuarantees,
	}, nil
}

// ── Nested wrapper types ──────────────────────────────────────────────────────

// TemplateInfo wraps the proto TemplateInfo with no external proto dependencies.
type TemplateInfo struct {
	TemplateId        string
	DisplayName       string
	Description       string
	ScopeCapabilities []*ScopedCapabilities
	Status            types.TemplateStatus
	AlgorithmDetails  *types.AlgorithmDetails // no wrapper for algorithm details for now
	DeprecationNotice string
	Standards         []string
	CycloneDXFormat   *types.CycloneDXAlgorithmProperties // no wrapper for CycloneDX properties for now
}

func TemplateInfoFromProto(t *types.TemplateInfo) (*TemplateInfo, error) {
	if t == nil {
		return nil, nil
	}
	scopedCaps := make([]*ScopedCapabilities, 0, len(t.ScopedCapabilities))
	for _, sc := range t.ScopedCapabilities {
		cap, err := scopedCapabilitiesFromProto(sc)
		if err != nil {
			return nil, fmt.Errorf("failed to convert from proto: %w", err)
		}
		if cap != nil {
			scopedCaps = append(scopedCaps, cap)
		}
	}
	return &TemplateInfo{
		TemplateId:        t.TemplateId,
		DisplayName:       t.DisplayName,
		Description:       t.Description,
		ScopeCapabilities: scopedCaps,
		Status:            t.Status,
		AlgorithmDetails:  t.Algorithm,
		DeprecationNotice: t.DeprecationNotice,
		Standards:         t.Standards,
		CycloneDXFormat:   t.Cyclonedx,
	}, nil
}
