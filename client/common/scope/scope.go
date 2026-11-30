package scope

import "github.com/agile-crypto/citius-api-go/gen/go/types"

// Scope is the SDK-level type for the operational variant of a cryptographic primitive.
// Each constant identifies a distinct caller interface: the set of parameters the caller
// must supply, independent of the concrete algorithm chosen by policy.
type Scope int

const unknownScopeStr = "unknown"

const (
	Unknown Scope = iota // zero-value scope, used when scope is not applicable or not specified
	// ── Signature ──────────────────────────────────────────────────────────────
	SignatureStandard             // Sign message directly
	SignatureWithContext          // Sign with domain separation context
	SignaturePrehashed            // Sign pre-computed digest
	SignaturePrehashedWithContext // Sign digest with context

	// ── AEAD ───────────────────────────────────────────────────────────────────
	AeadStandard      // Standard AEAD (nonce, optional AAD)
	AeadDeterministic // Deterministic AEAD (no nonce, AAD required)
	AeadStreaming     // Streaming AEAD (segment size param)

	// ── MAC ────────────────────────────────────────────────────────────────────
	MacStandard  // Standard MAC
	MacStreaming // Streaming MAC (incremental update)

	// ── KEM ────────────────────────────────────────────────────────────────────
	KemStandard // Standard KEM
	KemHybrid   // Hybrid classical + PQ KEM

	// ── Key Agreement ──────────────────────────────────────────────────────────
	KeyAgreementStandard // Standard ECDH/X25519
	KeyAgreementHybrid   // Hybrid classical + PQ key agreement

	// ── KDF ────────────────────────────────────────────────────────────────────
	KdfExtractExpand // IKM + salt + info → key (HKDF)
	KdfPassword      // password + salt + cost → key (PBKDF2, Argon2)
	KdfAgreement     // peer public key → shared secret (ECDH, X25519/X448)
	KdfCounter       // label + context + counter format → key (SP800-108)
	KdfTls           // cipher suite + seed → key material (TLS PRF, TLS 1.2)
	KdfGost          // ukm → key (GOST R 34.11)
	KdfVendor        // custom parameters → key (vendor-specific)

	// ── Hash ───────────────────────────────────────────────────────────────────
	HashStandard // Standard hash function
	HashXof      // Extendable output function

	// ── Key Wrapping ───────────────────────────────────────────────────────────
	KeyWrappingStandard    // Standard key wrap
	KeyWrappingWithPadding // Key wrap with padding

	// ── Symmetric Cipher ───────────────────────────────────────────────────────
	SymmetricCipherBlock  // Block cipher (CBC, ECB) — provider generates IV
	SymmetricCipherStream // Stream cipher (CTR, OFB) — provider generates IV

	// ── Disk Encryption ────────────────────────────────────────────────────────
	DiskEncryptionStandard // AES-XTS (IEEE 1619) — caller provides tweak

	// ── Generic Secret ─────────────────────────────────────────────────────────
	GenericSecretStandard // Standard generic secret management

	// Upper bound for enum
	maxScope
)

func (s Scope) IsValid() bool {
	return Unknown < s && s < maxScope
}

// String returns the unique string identifier for this Scope in the format
// "<primitive>_<_name>" using snake_case.
func (s Scope) String() string {
	switch s {
	case SignatureStandard:
		return "signature_standard"
	case SignatureWithContext:
		return "signature_with_context"
	case SignaturePrehashed:
		return "signature_prehashed"
	case SignaturePrehashedWithContext:
		return "signature_prehashed_with_context"
	case AeadStandard:
		return "aead_standard"
	case AeadDeterministic:
		return "aead_deterministic"
	case AeadStreaming:
		return "aead_streaming"
	case MacStandard:
		return "mac_standard"
	case MacStreaming:
		return "mac_streaming"
	case KemStandard:
		return "kem_standard"
	case KemHybrid:
		return "kem_hybrid"
	case KeyAgreementStandard:
		return "key_agreement_standard"
	case KeyAgreementHybrid:
		return "key_agreement_hybrid"
	case KdfExtractExpand:
		return "kdf_extract_expand"
	case KdfPassword:
		return "kdf_password"
	case KdfAgreement:
		return "kdf_agreement"
	case KdfCounter:
		return "kdf_counter"
	case KdfTls:
		return "kdf_tls"
	case KdfGost:
		return "kdf_gost"
	case KdfVendor:
		return "kdf_vendor"
	case HashStandard:
		return "hash_standard"
	case HashXof:
		return "hash_xof"
	case KeyWrappingStandard:
		return "key_wrapping_standard"
	case KeyWrappingWithPadding:
		return "key_wrapping_with_padding"
	case SymmetricCipherBlock:
		return "symmetric_cipher_block"
	case SymmetricCipherStream:
		return "symmetric_cipher_stream"
	case DiskEncryptionStandard:
		return "disk_encryption_standard"
	case GenericSecretStandard:
		return "generic_secret_standard"
	default:
		return unknownScopeStr
	}
}

// ListScopes returns a slice of all defined Scopes, in ascending order.
func ListScopes() []Scope {
	res := make([]Scope, 0, maxScope-1)
	for s := Unknown + 1; s < maxScope; s++ {
		res = append(res, s)
	}
	return res
}

// ToProto returns the proto-layer enum value for this Scope.
// Because each primitive has its own proto enum type, the concrete type of the
// returned value varies; use a type switch to obtain it (e.g. types.Signature).
// Returns nil for an unknown Scope.
func (s Scope) ToProto() any {
	switch s {
	// Signature
	case SignatureStandard:
		return types.SignatureScope_SIGNATURE_SCOPE_STANDARD
	case SignatureWithContext:
		return types.SignatureScope_SIGNATURE_SCOPE_WITH_CONTEXT
	case SignaturePrehashed:
		return types.SignatureScope_SIGNATURE_SCOPE_PREHASHED
	case SignaturePrehashedWithContext:
		return types.SignatureScope_SIGNATURE_SCOPE_PREHASHED_WITH_CONTEXT
	// AEAD
	case AeadStandard:
		return types.AeadScope_AEAD_SCOPE_STANDARD
	case AeadDeterministic:
		return types.AeadScope_AEAD_SCOPE_DETERMINISTIC
	case AeadStreaming:
		return types.AeadScope_AEAD_SCOPE_STREAMING
	// MAC
	case MacStandard:
		return types.MacScope_MAC_SCOPE_STANDARD
	case MacStreaming:
		return types.MacScope_MAC_SCOPE_STREAMING
	// KEM
	case KemStandard:
		return types.KemScope_KEM_SCOPE_STANDARD
	case KemHybrid:
		return types.KemScope_KEM_SCOPE_HYBRID
	// Key Agreement
	case KeyAgreementStandard:
		return types.KeyAgreementScope_KEY_AGREEMENT_SCOPE_STANDARD
	case KeyAgreementHybrid:
		return types.KeyAgreementScope_KEY_AGREEMENT_SCOPE_HYBRID
	// KDF
	case KdfExtractExpand:
		return types.KdfScope_KDF_SCOPE_EXTRACT_EXPAND
	case KdfPassword:
		return types.KdfScope_KDF_SCOPE_PASSWORD
	case KdfAgreement:
		return types.KdfScope_KDF_SCOPE_AGREEMENT
	case KdfCounter:
		return types.KdfScope_KDF_SCOPE_COUNTER
	case KdfTls:
		return types.KdfScope_KDF_SCOPE_TLS
	case KdfGost:
		return types.KdfScope_KDF_SCOPE_GOST
	case KdfVendor:
		return types.KdfScope_KDF_SCOPE_VENDOR
	// Hash
	case HashStandard:
		return types.HashScope_HASH_SCOPE_STANDARD
	case HashXof:
		return types.HashScope_HASH_SCOPE_XOF
	// Key Wrapping
	case KeyWrappingStandard:
		return types.KeyWrappingScope_KEY_WRAPPING_SCOPE_STANDARD
	case KeyWrappingWithPadding:
		return types.KeyWrappingScope_KEY_WRAPPING_SCOPE_WITH_PADDING
	// Symmetric Cipher
	case SymmetricCipherBlock:
		return types.SymmetricCipherScope_SYMMETRIC_CIPHER_SCOPE_BLOCK
	case SymmetricCipherStream:
		return types.SymmetricCipherScope_SYMMETRIC_CIPHER_SCOPE_STREAM
	// Disk Encryption
	case DiskEncryptionStandard:
		return types.DiskEncryptionScope_DISK_ENCRYPTION_SCOPE_STANDARD
	// Generic Secret
	case GenericSecretStandard:
		return types.GenericSecretScope_GENERIC_SECRET_SCOPE_STANDARD
	default:
		return nil
	}
}

// FromProto converts a proto-layer  enum value to the corresponding SDK .
// The proto argument must be one of the per-primitive proto enum types defined in
// the types package (e.g. types.Signature, types.Aead).
// UNSPECIFIED values and unrecognised inputs return (0, false).
func FromProto(proto any) (Scope, bool) {
	switch v := proto.(type) {
	case types.SignatureScope:
		switch v {
		case types.SignatureScope_SIGNATURE_SCOPE_STANDARD:
			return SignatureStandard, true
		case types.SignatureScope_SIGNATURE_SCOPE_WITH_CONTEXT:
			return SignatureWithContext, true
		case types.SignatureScope_SIGNATURE_SCOPE_PREHASHED:
			return SignaturePrehashed, true
		case types.SignatureScope_SIGNATURE_SCOPE_PREHASHED_WITH_CONTEXT:
			return SignaturePrehashedWithContext, true
		}
	case types.AeadScope:
		switch v {
		case types.AeadScope_AEAD_SCOPE_STANDARD:
			return AeadStandard, true
		case types.AeadScope_AEAD_SCOPE_DETERMINISTIC:
			return AeadDeterministic, true
		case types.AeadScope_AEAD_SCOPE_STREAMING:
			return AeadStreaming, true
		}
	case types.MacScope:
		switch v {
		case types.MacScope_MAC_SCOPE_STANDARD:
			return MacStandard, true
		case types.MacScope_MAC_SCOPE_STREAMING:
			return MacStreaming, true
		}
	case types.KemScope:
		switch v {
		case types.KemScope_KEM_SCOPE_STANDARD:
			return KemStandard, true
		case types.KemScope_KEM_SCOPE_HYBRID:
			return KemHybrid, true
		}
	case types.KeyAgreementScope:
		switch v {
		case types.KeyAgreementScope_KEY_AGREEMENT_SCOPE_STANDARD:
			return KeyAgreementStandard, true
		case types.KeyAgreementScope_KEY_AGREEMENT_SCOPE_HYBRID:
			return KeyAgreementHybrid, true
		}
	case types.KdfScope:
		switch v {
		case types.KdfScope_KDF_SCOPE_EXTRACT_EXPAND:
			return KdfExtractExpand, true
		case types.KdfScope_KDF_SCOPE_PASSWORD:
			return KdfPassword, true
		case types.KdfScope_KDF_SCOPE_AGREEMENT:
			return KdfAgreement, true
		case types.KdfScope_KDF_SCOPE_COUNTER:
			return KdfCounter, true
		case types.KdfScope_KDF_SCOPE_TLS:
			return KdfTls, true
		case types.KdfScope_KDF_SCOPE_GOST:
			return KdfGost, true
		case types.KdfScope_KDF_SCOPE_VENDOR:
			return KdfVendor, true
		}
	case types.HashScope:
		switch v {
		case types.HashScope_HASH_SCOPE_STANDARD:
			return HashStandard, true
		case types.HashScope_HASH_SCOPE_XOF:
			return HashXof, true
		}
	case types.KeyWrappingScope:
		switch v {
		case types.KeyWrappingScope_KEY_WRAPPING_SCOPE_STANDARD:
			return KeyWrappingStandard, true
		case types.KeyWrappingScope_KEY_WRAPPING_SCOPE_WITH_PADDING:
			return KeyWrappingWithPadding, true
		}
	case types.SymmetricCipherScope:
		switch v {
		case types.SymmetricCipherScope_SYMMETRIC_CIPHER_SCOPE_BLOCK:
			return SymmetricCipherBlock, true
		case types.SymmetricCipherScope_SYMMETRIC_CIPHER_SCOPE_STREAM:
			return SymmetricCipherStream, true
		}
	case types.DiskEncryptionScope:
		if v == types.DiskEncryptionScope_DISK_ENCRYPTION_SCOPE_STANDARD {
			return DiskEncryptionStandard, true
		}
	case types.GenericSecretScope:
		if v == types.GenericSecretScope_GENERIC_SECRET_SCOPE_STANDARD {
			return GenericSecretStandard, true
		}
	}
	return Unknown, false
}
