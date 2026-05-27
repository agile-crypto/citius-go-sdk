package keymanagement

import (
	"github.ibm.com/citius/go-sdk/client/common/primitive"
	"github.ibm.com/citius/go-sdk/client/common/scope"
	"github.ibm.com/citius/go-sdk/gen/go/types"
)

// Helper to build a strongly typed protobuf scope specification from a scope and a list of options.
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
func buildScopeSpecification(scope scope.Scope, opts ...Option) *types.ScopeSpecification {
	opt := getOpts(opts...)
	switch primitive.GetPrimitive(scope) {
	case primitive.Aead:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_Aead{
				Aead: &types.AeadScopeSpec{
					Scope:                scope.ToProto().(types.AeadScope),
					Security:             opt.withSecurityProperties.ToProto(),
					AdditionalProperties: opt.withAdditionalProperties,
					NonceMisuseResistant: opt.withNonceMisuseResistance,
				},
			},
		}
	case primitive.DiskEncryption:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_DiskEncryption{
				DiskEncryption: &types.DiskEncryptionScopeSpec{
					Scope:                scope.ToProto().(types.DiskEncryptionScope),
					Security:             opt.withSecurityProperties.ToProto(),
					AdditionalProperties: opt.withAdditionalProperties,
				},
			},
		}
	case primitive.GenericSecret:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_GenericSecret{
				GenericSecret: &types.GenericSecretScopeSpec{
					Scope:                scope.ToProto().(types.GenericSecretScope),
					Security:             opt.withSecurityProperties.ToProto(),
					AdditionalProperties: opt.withAdditionalProperties,
				},
			},
		}
	case primitive.KeyAgreement:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_KeyAgreement{
				KeyAgreement: &types.KeyAgreementScopeSpec{
					Scope:                scope.ToProto().(types.KeyAgreementScope),
					Security:             opt.withSecurityProperties.ToProto(),
					AdditionalProperties: opt.withAdditionalProperties,
					ForwardSecrecy:       opt.withForwardSecrecy,
				},
			},
		}
	case primitive.Hash:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_Hash{
				Hash: &types.HashScopeSpec{
					Scope:                scope.ToProto().(types.HashScope),
					Security:             opt.withSecurityProperties.ToProto(),
					AdditionalProperties: opt.withAdditionalProperties,
				},
			},
		}
	case primitive.Kdf:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_Kdf{
				Kdf: &types.KdfScopeSpec{
					Scope:                scope.ToProto().(types.KdfScope),
					Security:             opt.withSecurityProperties.ToProto(),
					AdditionalProperties: opt.withAdditionalProperties,
					MemoryHard:           opt.withMemoryHard,
				},
			},
		}
	case primitive.Kem:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_Kem{
				Kem: &types.KemScopeSpec{
					Scope:                scope.ToProto().(types.KemScope),
					Security:             opt.withSecurityProperties.ToProto(),
					AdditionalProperties: opt.withAdditionalProperties,
				},
			},
		}
	case primitive.KeyWrapping:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_KeyWrapping{
				KeyWrapping: &types.KeyWrappingScopeSpec{
					Scope:                scope.ToProto().(types.KeyWrappingScope),
					Security:             opt.withSecurityProperties.ToProto(),
					AdditionalProperties: opt.withAdditionalProperties,
				},
			},
		}
	case primitive.Mac:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_Mac{
				Mac: &types.MacScopeSpec{
					Scope:                scope.ToProto().(types.MacScope),
					Security:             opt.withSecurityProperties.ToProto(),
					AdditionalProperties: opt.withAdditionalProperties,
				},
			},
		}
	case primitive.Signature:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_Signature{
				Signature: &types.SignatureScopeSpec{
					Scope:                scope.ToProto().(types.SignatureScope),
					Security:             opt.withSecurityProperties.ToProto(),
					AdditionalProperties: opt.withAdditionalProperties,
					NonMalleable:         opt.withNonMalleable,
					Deterministic:        opt.withDeterministic,
				},
			},
		}
	case primitive.SymmetricCipher:
		return &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_SymmetricCipher{
				SymmetricCipher: &types.SymmetricCipherScopeSpec{
					Scope:                scope.ToProto().(types.SymmetricCipherScope),
					Security:             opt.withSecurityProperties.ToProto(),
					AdditionalProperties: opt.withAdditionalProperties,
				},
			},
		}
	default:
		return nil
	}
}
