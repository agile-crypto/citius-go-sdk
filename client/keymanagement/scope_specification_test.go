package keymanagement

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.ibm.com/citius/go-sdk/client/common"
	"github.ibm.com/citius/go-sdk/client/common/scope"
	"github.ibm.com/citius/go-sdk/gen/go/types"
)

// extractScopeSpecFields returns (Security, AdditionalProperties) from any ScopeSpec variant.
func extractScopeSpecFields(s *types.ScopeSpecification) (any, *types.UniversalSecurityProperties, map[string]string) {
	switch v := s.ScopeSpec.(type) {
	case *types.ScopeSpecification_Aead:
		return v.Aead.Scope, v.Aead.Security, v.Aead.AdditionalProperties
	case *types.ScopeSpecification_DiskEncryption:
		return v.DiskEncryption.Scope, v.DiskEncryption.Security, v.DiskEncryption.AdditionalProperties
	case *types.ScopeSpecification_GenericSecret:
		return v.GenericSecret.Scope, v.GenericSecret.Security, v.GenericSecret.AdditionalProperties
	case *types.ScopeSpecification_KeyAgreement:
		return v.KeyAgreement.Scope, v.KeyAgreement.Security, v.KeyAgreement.AdditionalProperties
	case *types.ScopeSpecification_Hash:
		return v.Hash.Scope, v.Hash.Security, v.Hash.AdditionalProperties
	case *types.ScopeSpecification_Kdf:
		return v.Kdf.Scope, v.Kdf.Security, v.Kdf.AdditionalProperties
	case *types.ScopeSpecification_Kem:
		return v.Kem.Scope, v.Kem.Security, v.Kem.AdditionalProperties
	case *types.ScopeSpecification_KeyWrapping:
		return v.KeyWrapping.Scope, v.KeyWrapping.Security, v.KeyWrapping.AdditionalProperties
	case *types.ScopeSpecification_Mac:
		return v.Mac.Scope, v.Mac.Security, v.Mac.AdditionalProperties
	case *types.ScopeSpecification_Signature:
		return v.Signature.Scope, v.Signature.Security, v.Signature.AdditionalProperties
	case *types.ScopeSpecification_SymmetricCipher:
		return v.SymmetricCipher.Scope, v.SymmetricCipher.Security, v.SymmetricCipher.AdditionalProperties
	default:
		return nil, nil, nil
	}
}
func TestScopeSpecification_Completeness(t *testing.T) {
	tc := []struct {
		name            string
		securityProps   *common.SecurityProperties
		additionalProps map[string]string
	}{
		{
			name:            "no options",
			securityProps:   nil,
			additionalProps: nil,
		},
		{
			name: "only security properties",
			securityProps: &common.SecurityProperties{
				SecurityStrength: 128,
				SecurityLevel:    types.NistSecurityLevel_NIST_SECURITY_LEVEL_1,
				QuantumSafe:      false,
			},
			additionalProps: nil,
		},
		{
			name:            "only additional properties",
			securityProps:   nil,
			additionalProps: map[string]string{"vendor": "example"},
		},
		{
			name: "both security and additional properties",
			securityProps: &common.SecurityProperties{
				SecurityStrength: 256,
				SecurityLevel:    types.NistSecurityLevel_NIST_SECURITY_LEVEL_3,
				QuantumSafe:      true,
			},
			additionalProps: map[string]string{"vendor": "example"},
		},
	}
	for _, tt := range tc {
		t.Run(tt.name, func(t *testing.T) {
			for _, scope := range scope.ListScopes() {
				spec := buildScopeSpecification(scope, WithSecurityProperties(tt.securityProps), WithAdditionalProperties(tt.additionalProps))
				require.NotNil(t, spec, "Scope specification for scope %v is nil", scope.String())
				pScope, security, additional := extractScopeSpecFields(spec)
				require.NotNil(t, pScope, "Scope field is nil for scope %v", scope.String())
				require.Equal(t, scope.ToProto(), pScope, "Scope does not match for scope %v", scope.String())
				require.Equal(t, tt.securityProps.ToProto(), security)
				require.Equal(t, tt.additionalProps, additional)
			}
		})
	}
}

func TestScopeSpecification_SignatureOptions(t *testing.T) {
	scope := scope.SignatureStandard
	props := &common.SecurityProperties{
		SecurityStrength: 256,
	}
	spec := buildScopeSpecification(scope,
		WithSecurityProperties(props),
		WithNonMalleable(),
		WithDeterministic(),
		WithAdditionalProperties(map[string]string{"vendor": "example"}),
	)
	sigSpec, ok := spec.ScopeSpec.(*types.ScopeSpecification_Signature)
	require.True(t, ok, "Scope specification is not a signature scope specification")
	require.Equal(t, sigSpec.Signature.Security, props.ToProto(), "Security properties do not match")
	require.NotNil(t, sigSpec.Signature.NonMalleable, "Non-malleability option is nil")
	require.True(t, *sigSpec.Signature.NonMalleable, "Non-malleability option is false")
	require.NotNil(t, sigSpec.Signature.Deterministic, "Deterministic option is nil")
	require.True(t, *sigSpec.Signature.Deterministic, "Deterministic option is false")
	require.Equal(t, sigSpec.Signature.AdditionalProperties["vendor"], "example", "Additional properties do not match")
}

func TestScopeSpecification_AEADOptions(t *testing.T) {
	scope := scope.AeadStandard
	props := &common.SecurityProperties{
		SecurityStrength: 128,
	}
	spec := buildScopeSpecification(scope,
		WithSecurityProperties(props),
		WithNonceMisuseResistance(),
		WithAdditionalProperties(map[string]string{"vendor": "example"}),
	)
	aeadSpec, ok := spec.ScopeSpec.(*types.ScopeSpecification_Aead)
	require.True(t, ok, "Scope specification is not an AEAD scope specification")
	require.Equal(t, aeadSpec.Aead.Security, props.ToProto(), "Security properties do not match")
	require.NotNil(t, aeadSpec.Aead.NonceMisuseResistant, "Nonce misuse resistance option is nil")
	require.True(t, *aeadSpec.Aead.NonceMisuseResistant, "Nonce misuse resistance option is false")
	require.Equal(t, aeadSpec.Aead.AdditionalProperties["vendor"], "example", "Additional properties do not match")
}

func TestScopeSpecification_KeyAgreementOptions(t *testing.T) {
	scope := scope.KeyAgreementStandard
	props := &common.SecurityProperties{
		SecurityStrength: 192,
	}
	spec := buildScopeSpecification(scope,
		WithSecurityProperties(props),
		WithForwardSecrecy(),
		WithAdditionalProperties(map[string]string{"vendor": "example"}),
	)
	kaSpec, ok := spec.ScopeSpec.(*types.ScopeSpecification_KeyAgreement)
	require.True(t, ok, "Scope specification is not a key agreement scope specification")
	require.Equal(t, kaSpec.KeyAgreement.Security, props.ToProto(), "Security properties do not match")
	require.NotNil(t, kaSpec.KeyAgreement.ForwardSecrecy, "Forward secrecy option is nil")
	require.True(t, *kaSpec.KeyAgreement.ForwardSecrecy, "Forward secrecy option is false")
	require.Equal(t, kaSpec.KeyAgreement.AdditionalProperties["vendor"], "example", "Additional properties do not match")
}

func TestScopeSpecification_KDFOptions(t *testing.T) {
	scope := scope.KdfPassword
	props := &common.SecurityProperties{
		SecurityStrength: 256,
	}
	spec := buildScopeSpecification(scope,
		WithSecurityProperties(props),
		WithMemoryHard(),
		WithAdditionalProperties(map[string]string{"vendor": "example"}),
	)
	kdfSpec, ok := spec.ScopeSpec.(*types.ScopeSpecification_Kdf)
	require.True(t, ok, "Scope specification is not a KDF scope specification")
	require.Equal(t, kdfSpec.Kdf.Security, props.ToProto(), "Security properties do not match")
	require.NotNil(t, kdfSpec.Kdf.MemoryHard, "Memory-hard option is nil")
	require.True(t, *kdfSpec.Kdf.MemoryHard, "Memory-hard option is false")
	require.Equal(t, kdfSpec.Kdf.AdditionalProperties["vendor"], "example", "Additional properties do not match")
}
