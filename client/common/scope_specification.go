package common

import (
	"fmt"

	"github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-go-sdk/client/common/primitive"
	"github.com/agile-crypto/citius-go-sdk/client/common/scope"
)

type ScopeSpecification struct {
	Scope                  scope.Scope
	SecurityProps          *SecurityProperties
	PrimitiveSpecificProps PrimitiveSpecificProperties
	AdditionalProps        map[string]string
}

// Creates a ScopeSpecification for the given scope and options. A scope specification behaves as
// a filter for listing keys or repositories, as a requirement for key generation (only keys matching the scope specification
// will be listed or generated), or as a set of properties for a given algorithm template. A scope specification is
// defined by a scope and a set of optional properties.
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
func NewScopeSpecification(scope scope.Scope, securityProps *SecurityProperties, primitiveSpecificProps PrimitiveSpecificProperties,
	additionalProps map[string]string) (*ScopeSpecification, error) {
	if !scope.IsValid() {
		return nil, fmt.Errorf("invalid scope: %s", scope)
	}
	if primitiveSpecificProps != nil && primitive.GetPrimitive(scope) != primitiveSpecificProps.GetPrimitive() {
		return nil, fmt.Errorf("primitive (%s) for given scope (%s) does not match the primitive of the primitive-specific properties (%s)",
			primitive.GetPrimitive(scope), scope, primitiveSpecificProps.GetPrimitive())
	}
	return &ScopeSpecification{
		Scope:                  scope,
		SecurityProps:          securityProps,
		PrimitiveSpecificProps: primitiveSpecificProps,
		AdditionalProps:        additionalProps,
	}, nil
}

func extractScope(dest *scope.Scope, v any) error {
	scope, ok := scope.FromProto(v)
	if !ok {
		return fmt.Errorf("failed to extract scope from proto")
	}
	*dest = scope
	return nil
}

func ScopeSpecificationFromProto(s *types.ScopeSpecification) (*ScopeSpecification, error) {
	var scope scope.Scope
	var protoSecurityProps *types.UniversalSecurityProperties
	var primitiveProps PrimitiveSpecificProperties
	var additionalProps map[string]string
	var err error
	if s == nil {
		return nil, fmt.Errorf("scope specification proto is nil")
	}
	if s.ScopeSpec == nil {
		return nil, fmt.Errorf("scope specification proto is missing scope spec")
	}
	switch v := s.ScopeSpec.(type) {
	case *types.ScopeSpecification_Aead:
		err = extractScope(&scope, v.Aead.Scope)
		protoSecurityProps = v.Aead.Security
		additionalProps = v.Aead.AdditionalProperties
		if v.Aead.NonceMisuseResistant != nil {
			primitiveProps = &AEADProperties{
				NonceMisuseResistant: *v.Aead.NonceMisuseResistant,
			}
		}
	case *types.ScopeSpecification_DiskEncryption:
		err = extractScope(&scope, v.DiskEncryption.Scope)
		protoSecurityProps = v.DiskEncryption.Security
		additionalProps = v.DiskEncryption.AdditionalProperties
	case *types.ScopeSpecification_GenericSecret:
		err = extractScope(&scope, v.GenericSecret.Scope)
		protoSecurityProps = v.GenericSecret.Security
		additionalProps = v.GenericSecret.AdditionalProperties
	case *types.ScopeSpecification_KeyAgreement:
		err = extractScope(&scope, v.KeyAgreement.Scope)
		protoSecurityProps = v.KeyAgreement.Security
		additionalProps = v.KeyAgreement.AdditionalProperties
		if v.KeyAgreement.ForwardSecrecy != nil {
			primitiveProps = &KeyAgreementProperties{
				ForwardSecrecy: *v.KeyAgreement.ForwardSecrecy,
			}
		}
	case *types.ScopeSpecification_Hash:
		err = extractScope(&scope, v.Hash.Scope)
		protoSecurityProps = v.Hash.Security
		additionalProps = v.Hash.AdditionalProperties
	case *types.ScopeSpecification_Kdf:
		err = extractScope(&scope, v.Kdf.Scope)
		protoSecurityProps = v.Kdf.Security
		additionalProps = v.Kdf.AdditionalProperties
		if v.Kdf.MemoryHard != nil {
			primitiveProps = &KDFProperties{
				MemoryHard: *v.Kdf.MemoryHard,
			}
		}
	case *types.ScopeSpecification_Kem:
		err = extractScope(&scope, v.Kem.Scope)
		protoSecurityProps = v.Kem.Security
		additionalProps = v.Kem.AdditionalProperties
	case *types.ScopeSpecification_KeyWrapping:
		err = extractScope(&scope, v.KeyWrapping.Scope)
		protoSecurityProps = v.KeyWrapping.Security
		additionalProps = v.KeyWrapping.AdditionalProperties
	case *types.ScopeSpecification_Mac:
		err = extractScope(&scope, v.Mac.Scope)
		protoSecurityProps = v.Mac.Security
		additionalProps = v.Mac.AdditionalProperties
	case *types.ScopeSpecification_Signature:
		err = extractScope(&scope, v.Signature.Scope)
		protoSecurityProps = v.Signature.Security
		additionalProps = v.Signature.AdditionalProperties
		if v.Signature.NonMalleable != nil || v.Signature.Deterministic != nil {
			primitiveProps = &SignatureProperties{
				NonMalleable:  v.Signature.NonMalleable != nil && *v.Signature.NonMalleable,
				Deterministic: v.Signature.Deterministic != nil && *v.Signature.Deterministic,
			}
		}
	case *types.ScopeSpecification_SymmetricCipher:
		err = extractScope(&scope, v.SymmetricCipher.Scope)
		protoSecurityProps = v.SymmetricCipher.Security
		additionalProps = v.SymmetricCipher.AdditionalProperties
	default:
		return nil, fmt.Errorf("invalid scope specification proto: missing or unrecognized scope")
	}

	if err != nil {
		return nil, fmt.Errorf("error reading scope from proto: %w", err)
	}
	return &ScopeSpecification{
		Scope:                  scope,
		SecurityProps:          SecurityPropertiesFromProto(protoSecurityProps),
		PrimitiveSpecificProps: primitiveProps,
		AdditionalProps:        additionalProps,
	}, nil
}

// func checkScopeMatchesPrimitiveSpecificProperties(scope scope.Scope, props PrimitiveSpecificProperties) error {
// 	if props == nil {
// 		return nil
// 	}
// 	if primitive.GetPrimitive(scope) != props.GetPrimitive() {
// 		return fmt.Errorf("primitive (%s) for scope (%s) does not match the primitive of the primitive-specific properties (%s)", primitive.GetPrimitive(scope), scope, props.GetPrimitive())
// 	}
// 	return nil
// }

// Helper to build a protobuf [types.ScopeSpecification] from a scope and a list of options.
func (s *ScopeSpecification) ToProto() (*types.ScopeSpecification, error) {
	switch primitive.GetPrimitive(s.Scope) {
	case primitive.Aead:
		props := &AEADProperties{}
		if s.PrimitiveSpecificProps != nil {
			props = s.PrimitiveSpecificProps.(*AEADProperties)
		}
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_Aead{
				Aead: &types.AeadScopeSpec{
					Scope:                s.Scope.ToProto().(types.AeadScope),
					Security:             s.SecurityProps.ToProto(),
					AdditionalProperties: s.AdditionalProps,
					NonceMisuseResistant: &props.NonceMisuseResistant,
				},
			},
		}, nil
	case primitive.DiskEncryption:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_DiskEncryption{
				DiskEncryption: &types.DiskEncryptionScopeSpec{
					Scope:                s.Scope.ToProto().(types.DiskEncryptionScope),
					Security:             s.SecurityProps.ToProto(),
					AdditionalProperties: s.AdditionalProps,
				},
			},
		}, nil
	case primitive.GenericSecret:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_GenericSecret{
				GenericSecret: &types.GenericSecretScopeSpec{
					Scope:                s.Scope.ToProto().(types.GenericSecretScope),
					Security:             s.SecurityProps.ToProto(),
					AdditionalProperties: s.AdditionalProps,
				},
			},
		}, nil
	case primitive.KeyAgreement:
		props := &KeyAgreementProperties{}
		if s.PrimitiveSpecificProps != nil {
			props = s.PrimitiveSpecificProps.(*KeyAgreementProperties)
		}
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_KeyAgreement{
				KeyAgreement: &types.KeyAgreementScopeSpec{
					Scope:                s.Scope.ToProto().(types.KeyAgreementScope),
					Security:             s.SecurityProps.ToProto(),
					AdditionalProperties: s.AdditionalProps,
					ForwardSecrecy:       &props.ForwardSecrecy,
				},
			},
		}, nil
	case primitive.Hash:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_Hash{
				Hash: &types.HashScopeSpec{
					Scope:                s.Scope.ToProto().(types.HashScope),
					Security:             s.SecurityProps.ToProto(),
					AdditionalProperties: s.AdditionalProps,
				},
			},
		}, nil
	case primitive.Kdf:
		props := &KDFProperties{}
		if s.PrimitiveSpecificProps != nil {
			props = s.PrimitiveSpecificProps.(*KDFProperties)
		}
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_Kdf{
				Kdf: &types.KdfScopeSpec{
					Scope:                s.Scope.ToProto().(types.KdfScope),
					Security:             s.SecurityProps.ToProto(),
					AdditionalProperties: s.AdditionalProps,
					MemoryHard:           &props.MemoryHard,
				},
			},
		}, nil
	case primitive.Kem:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_Kem{
				Kem: &types.KemScopeSpec{
					Scope:                s.Scope.ToProto().(types.KemScope),
					Security:             s.SecurityProps.ToProto(),
					AdditionalProperties: s.AdditionalProps,
				},
			},
		}, nil
	case primitive.KeyWrapping:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_KeyWrapping{
				KeyWrapping: &types.KeyWrappingScopeSpec{
					Scope:                s.Scope.ToProto().(types.KeyWrappingScope),
					Security:             s.SecurityProps.ToProto(),
					AdditionalProperties: s.AdditionalProps,
				},
			},
		}, nil
	case primitive.Mac:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_Mac{
				Mac: &types.MacScopeSpec{
					Scope:                s.Scope.ToProto().(types.MacScope),
					Security:             s.SecurityProps.ToProto(),
					AdditionalProperties: s.AdditionalProps,
				},
			},
		}, nil
	case primitive.Signature:
		props := &SignatureProperties{}
		if s.PrimitiveSpecificProps != nil {
			props = s.PrimitiveSpecificProps.(*SignatureProperties)
		}
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_Signature{
				Signature: &types.SignatureScopeSpec{
					Scope:                s.Scope.ToProto().(types.SignatureScope),
					Security:             s.SecurityProps.ToProto(),
					AdditionalProperties: s.AdditionalProps,
					NonMalleable:         &props.NonMalleable,
					Deterministic:        &props.Deterministic,
				},
			},
		}, nil
	case primitive.SymmetricCipher:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_SymmetricCipher{
				SymmetricCipher: &types.SymmetricCipherScopeSpec{
					Scope:                s.Scope.ToProto().(types.SymmetricCipherScope),
					Security:             s.SecurityProps.ToProto(),
					AdditionalProperties: s.AdditionalProps,
				},
			},
		}, nil
	default:
		return nil, fmt.Errorf("missing or invalid scope")
	}
}
