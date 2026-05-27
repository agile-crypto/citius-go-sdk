package common

// Primitive identifies a cryptographic primitive family.
// Each primitive groups scopes that share the same key type and operational purpose.
type Primitive int

const (
	PrimitiveSignature      Primitive = iota + 1
	PrimitiveAead
	PrimitiveMac
	PrimitiveKem
	PrimitiveKeyAgreement
	PrimitiveKdf
	PrimitiveHash
	PrimitiveKeyWrapping
	PrimitiveSymmetricCipher
	PrimitiveDiskEncryption
	PrimitiveGenericSecret
)

// String returns the snake_case name of the primitive.
func (p Primitive) String() string {
	switch p {
	case PrimitiveSignature:
		return "signature"
	case PrimitiveAead:
		return "aead"
	case PrimitiveMac:
		return "mac"
	case PrimitiveKem:
		return "kem"
	case PrimitiveKeyAgreement:
		return "key_agreement"
	case PrimitiveKdf:
		return "kdf"
	case PrimitiveHash:
		return "hash"
	case PrimitiveKeyWrapping:
		return "key_wrapping"
	case PrimitiveSymmetricCipher:
		return "symmetric_cipher"
	case PrimitiveDiskEncryption:
		return "disk_encryption"
	case PrimitiveGenericSecret:
		return "generic_secret"
	default:
		return "unknown"
	}
}

// GetPrimitive returns the Primitive that the given Scope belongs to.
// Returns 0 for an unknown or zero-value scope.
func GetPrimitive(scope Scope) Primitive {
	switch scope {
	case ScopeSignatureStandard, ScopeSignatureWithContext,
		ScopeSignaturePrehashed, ScopeSignaturePrehashedWithContext:
		return PrimitiveSignature
	case ScopeAeadStandard, ScopeAeadDeterministic, ScopeAeadStreaming:
		return PrimitiveAead
	case ScopeMacStandard, ScopeMacStreaming:
		return PrimitiveMac
	case ScopeKemStandard, ScopeKemHybrid:
		return PrimitiveKem
	case ScopeKeyAgreementStandard, ScopeKeyAgreementHybrid:
		return PrimitiveKeyAgreement
	case ScopeKdfExtractExpand, ScopeKdfPassword, ScopeKdfAgreement,
		ScopeKdfCounter, ScopeKdfTls, ScopeKdfGost, ScopeKdfVendor:
		return PrimitiveKdf
	case ScopeHashStandard, ScopeHashXof:
		return PrimitiveHash
	case ScopeKeyWrappingStandard, ScopeKeyWrappingWithPadding:
		return PrimitiveKeyWrapping
	case ScopeSymmetricCipherBlock, ScopeSymmetricCipherStream:
		return PrimitiveSymmetricCipher
	case ScopeDiskEncryptionStandard:
		return PrimitiveDiskEncryption
	case ScopeGenericSecretStandard:
		return PrimitiveGenericSecret
	default:
		return 0
	}
}
