package primitive

import "github.com/agile-crypto/citius-go-sdk/client/common/scope"

// Primitive identifies a cryptographic primitive family.
// Each primitive groups scope.s that share the same key type and operational purpose.
type Primitive int

const (
	// Lower bound for enum. Serves as zero-value, used when primitive is not applicable or not specified
	Unknown Primitive = iota

	// ── Primitives ─────────────────────────────────────────────────────────────
	Signature
	Aead
	Mac
	Kem
	KeyAgreement
	Kdf
	Hash
	KeyWrapping
	SymmetricCipher
	DiskEncryption
	GenericSecret

	// Upper bound for enum
	maxPrimitive
)

func (p Primitive) IsValid() bool {
	return Unknown < p && p < maxPrimitive
}

// String returns the snake_case name of the primitive.
func (p Primitive) String() string {
	switch p {
	case Signature:
		return "signature"
	case Aead:
		return "aead"
	case Mac:
		return "mac"
	case Kem:
		return "kem"
	case KeyAgreement:
		return "key_agreement"
	case Kdf:
		return "kdf"
	case Hash:
		return "hash"
	case KeyWrapping:
		return "key_wrapping"
	case SymmetricCipher:
		return "symmetric_cipher"
	case DiskEncryption:
		return "disk_encryption"
	case GenericSecret:
		return "generic_secret"
	default:
		return "unknown"
	}
}

// GetPrimitive returns the Primitive that the given scope belongs to.
// Returns 0 for an unknown or zero-value scope.
func GetPrimitive(s scope.Scope) Primitive {
	switch s {
	case scope.SignatureStandard, scope.SignatureWithContext,
		scope.SignaturePrehashed, scope.SignaturePrehashedWithContext:
		return Signature
	case scope.AeadStandard, scope.AeadDeterministic, scope.AeadStreaming:
		return Aead
	case scope.MacStandard, scope.MacStreaming:
		return Mac
	case scope.KemStandard, scope.KemHybrid:
		return Kem
	case scope.KeyAgreementStandard, scope.KeyAgreementHybrid:
		return KeyAgreement
	case scope.KdfExtractExpand, scope.KdfPassword, scope.KdfAgreement,
		scope.KdfCounter, scope.KdfTls, scope.KdfGost, scope.KdfVendor:
		return Kdf
	case scope.HashStandard, scope.HashXof:
		return Hash
	case scope.KeyWrappingStandard, scope.KeyWrappingWithPadding:
		return KeyWrapping
	case scope.SymmetricCipherBlock, scope.SymmetricCipherStream:
		return SymmetricCipher
	case scope.DiskEncryptionStandard:
		return DiskEncryption
	case scope.GenericSecretStandard:
		return GenericSecret
	default:
		return Unknown
	}
}

// ListScopes returns the list of scopes that belong to this primitive.
func (p Primitive) ListScopes() []scope.Scope {
	switch p {
	case Signature:
		return []scope.Scope{scope.SignatureStandard, scope.SignatureWithContext, scope.SignaturePrehashed, scope.SignaturePrehashedWithContext}
	case Aead:
		return []scope.Scope{scope.AeadStandard, scope.AeadDeterministic, scope.AeadStreaming}
	case Mac:
		return []scope.Scope{scope.MacStandard, scope.MacStreaming}
	case Kem:
		return []scope.Scope{scope.KemStandard, scope.KemHybrid}
	case KeyAgreement:
		return []scope.Scope{scope.KeyAgreementStandard, scope.KeyAgreementHybrid}
	case Kdf:
		return []scope.Scope{scope.KdfExtractExpand, scope.KdfPassword, scope.KdfAgreement, scope.KdfCounter, scope.KdfTls, scope.KdfGost, scope.KdfVendor}
	case Hash:
		return []scope.Scope{scope.HashStandard, scope.HashXof}
	case KeyWrapping:
		return []scope.Scope{scope.KeyWrappingStandard, scope.KeyWrappingWithPadding}
	case SymmetricCipher:
		return []scope.Scope{scope.SymmetricCipherBlock, scope.SymmetricCipherStream}
	case DiskEncryption:
		return []scope.Scope{scope.DiskEncryptionStandard}
	case GenericSecret:
		return []scope.Scope{scope.GenericSecretStandard}
	default:
		return nil
	}
}

// ListPrimitives returns a slice of all defined Primitives, in ascending order.
func ListPrimitives() []Primitive {
	res := make([]Primitive, 0, maxPrimitive-1)
	for p := Unknown + 1; p < maxPrimitive; p++ {
		res = append(res, p)
	}
	return res
}
