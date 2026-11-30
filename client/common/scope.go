package common

import "github.com/agile-crypto/citius-api-go/gen/go/types"

// Scope is the SDK-level type for the operational variant of a cryptographic primitive.
// Each constant identifies a distinct caller interface: the set of parameters the caller
// must supply, independent of the concrete algorithm chosen by policy.
type Scope int

const (
	// ── Signature ──────────────────────────────────────────────────────────────
	ScopeSignatureStandard             Scope = iota + 1 // Sign message directly
	ScopeSignatureWithContext                           // Sign with domain separation context
	ScopeSignaturePrehashed                             // Sign pre-computed digest
	ScopeSignaturePrehashedWithContext                  // Sign digest with context

	// ── AEAD ───────────────────────────────────────────────────────────────────
	ScopeAeadStandard      // Standard AEAD (nonce, optional AAD)
	ScopeAeadDeterministic // Deterministic AEAD (no nonce, AAD required)
	ScopeAeadStreaming     // Streaming AEAD (segment size param)

	// ── MAC ────────────────────────────────────────────────────────────────────
	ScopeMacStandard  // Standard MAC
	ScopeMacStreaming // Streaming MAC (incremental update)

	// ── KEM ────────────────────────────────────────────────────────────────────
	ScopeKemStandard // Standard KEM
	ScopeKemHybrid   // Hybrid classical + PQ KEM

	// ── Key Agreement ──────────────────────────────────────────────────────────
	ScopeKeyAgreementStandard // Standard ECDH/X25519
	ScopeKeyAgreementHybrid   // Hybrid classical + PQ key agreement

	// ── KDF ────────────────────────────────────────────────────────────────────
	ScopeKdfExtractExpand // IKM + salt + info → key (HKDF)
	ScopeKdfPassword      // password + salt + cost → key (PBKDF2, Argon2)
	ScopeKdfAgreement     // peer public key → shared secret (ECDH, X25519/X448)
	ScopeKdfCounter       // label + context + counter format → key (SP800-108)
	ScopeKdfTls           // cipher suite + seed → key material (TLS PRF, TLS 1.2)
	ScopeKdfGost          // ukm → key (GOST R 34.11)
	ScopeKdfVendor        // custom parameters → key (vendor-specific)

	// ── Hash ───────────────────────────────────────────────────────────────────
	ScopeHashStandard // Standard hash function
	ScopeHashXof      // Extendable output function

	// ── Key Wrapping ───────────────────────────────────────────────────────────
	ScopeKeyWrappingStandard    // Standard key wrap
	ScopeKeyWrappingWithPadding // Key wrap with padding

	// ── Symmetric Cipher ───────────────────────────────────────────────────────
	ScopeSymmetricCipherBlock  // Block cipher (CBC, ECB) — provider generates IV
	ScopeSymmetricCipherStream // Stream cipher (CTR, OFB) — provider generates IV

	// ── Disk Encryption ────────────────────────────────────────────────────────
	ScopeDiskEncryptionStandard // AES-XTS (IEEE 1619) — caller provides tweak

	// ── Generic Secret ─────────────────────────────────────────────────────────
	ScopeGenericSecretStandard // Standard generic secret management
)

// String returns the unique string identifier for this scope in the format
// "<primitive>_<scope_name>" using snake_case.
func (s Scope) String() string {
	switch s {
	case ScopeSignatureStandard:
		return "signature_standard"
	case ScopeSignatureWithContext:
		return "signature_with_context"
	case ScopeSignaturePrehashed:
		return "signature_prehashed"
	case ScopeSignaturePrehashedWithContext:
		return "signature_prehashed_with_context"
	case ScopeAeadStandard:
		return "aead_standard"
	case ScopeAeadDeterministic:
		return "aead_deterministic"
	case ScopeAeadStreaming:
		return "aead_streaming"
	case ScopeMacStandard:
		return "mac_standard"
	case ScopeMacStreaming:
		return "mac_streaming"
	case ScopeKemStandard:
		return "kem_standard"
	case ScopeKemHybrid:
		return "kem_hybrid"
	case ScopeKeyAgreementStandard:
		return "key_agreement_standard"
	case ScopeKeyAgreementHybrid:
		return "key_agreement_hybrid"
	case ScopeKdfExtractExpand:
		return "kdf_extract_expand"
	case ScopeKdfPassword:
		return "kdf_password"
	case ScopeKdfAgreement:
		return "kdf_agreement"
	case ScopeKdfCounter:
		return "kdf_counter"
	case ScopeKdfTls:
		return "kdf_tls"
	case ScopeKdfGost:
		return "kdf_gost"
	case ScopeKdfVendor:
		return "kdf_vendor"
	case ScopeHashStandard:
		return "hash_standard"
	case ScopeHashXof:
		return "hash_xof"
	case ScopeKeyWrappingStandard:
		return "key_wrapping_standard"
	case ScopeKeyWrappingWithPadding:
		return "key_wrapping_with_padding"
	case ScopeSymmetricCipherBlock:
		return "symmetric_cipher_block"
	case ScopeSymmetricCipherStream:
		return "symmetric_cipher_stream"
	case ScopeDiskEncryptionStandard:
		return "disk_encryption_standard"
	case ScopeGenericSecretStandard:
		return "generic_secret_standard"
	default:
		return "unknown"
	}
}

// ToScopeProto returns the proto-layer enum value for this scope.
// Because each primitive has its own proto enum type, the concrete type of the
// returned value varies; use a type switch to obtain it (e.g. types.SignatureScope).
// Returns nil for an unknown scope.
func (s Scope) ToScopeProto() any {
	switch s {
	// Signature
	case ScopeSignatureStandard:
		return types.SignatureScope_SIGNATURE_SCOPE_STANDARD
	case ScopeSignatureWithContext:
		return types.SignatureScope_SIGNATURE_SCOPE_WITH_CONTEXT
	case ScopeSignaturePrehashed:
		return types.SignatureScope_SIGNATURE_SCOPE_PREHASHED
	case ScopeSignaturePrehashedWithContext:
		return types.SignatureScope_SIGNATURE_SCOPE_PREHASHED_WITH_CONTEXT
	// AEAD
	case ScopeAeadStandard:
		return types.AeadScope_AEAD_SCOPE_STANDARD
	case ScopeAeadDeterministic:
		return types.AeadScope_AEAD_SCOPE_DETERMINISTIC
	case ScopeAeadStreaming:
		return types.AeadScope_AEAD_SCOPE_STREAMING
	// MAC
	case ScopeMacStandard:
		return types.MacScope_MAC_SCOPE_STANDARD
	case ScopeMacStreaming:
		return types.MacScope_MAC_SCOPE_STREAMING
	// KEM
	case ScopeKemStandard:
		return types.KemScope_KEM_SCOPE_STANDARD
	case ScopeKemHybrid:
		return types.KemScope_KEM_SCOPE_HYBRID
	// Key Agreement
	case ScopeKeyAgreementStandard:
		return types.KeyAgreementScope_KEY_AGREEMENT_SCOPE_STANDARD
	case ScopeKeyAgreementHybrid:
		return types.KeyAgreementScope_KEY_AGREEMENT_SCOPE_HYBRID
	// KDF
	case ScopeKdfExtractExpand:
		return types.KdfScope_KDF_SCOPE_EXTRACT_EXPAND
	case ScopeKdfPassword:
		return types.KdfScope_KDF_SCOPE_PASSWORD
	case ScopeKdfAgreement:
		return types.KdfScope_KDF_SCOPE_AGREEMENT
	case ScopeKdfCounter:
		return types.KdfScope_KDF_SCOPE_COUNTER
	case ScopeKdfTls:
		return types.KdfScope_KDF_SCOPE_TLS
	case ScopeKdfGost:
		return types.KdfScope_KDF_SCOPE_GOST
	case ScopeKdfVendor:
		return types.KdfScope_KDF_SCOPE_VENDOR
	// Hash
	case ScopeHashStandard:
		return types.HashScope_HASH_SCOPE_STANDARD
	case ScopeHashXof:
		return types.HashScope_HASH_SCOPE_XOF
	// Key Wrapping
	case ScopeKeyWrappingStandard:
		return types.KeyWrappingScope_KEY_WRAPPING_SCOPE_STANDARD
	case ScopeKeyWrappingWithPadding:
		return types.KeyWrappingScope_KEY_WRAPPING_SCOPE_WITH_PADDING
	// Symmetric Cipher
	case ScopeSymmetricCipherBlock:
		return types.SymmetricCipherScope_SYMMETRIC_CIPHER_SCOPE_BLOCK
	case ScopeSymmetricCipherStream:
		return types.SymmetricCipherScope_SYMMETRIC_CIPHER_SCOPE_STREAM
	// Disk Encryption
	case ScopeDiskEncryptionStandard:
		return types.DiskEncryptionScope_DISK_ENCRYPTION_SCOPE_STANDARD
	// Generic Secret
	case ScopeGenericSecretStandard:
		return types.GenericSecretScope_GENERIC_SECRET_SCOPE_STANDARD
	default:
		return nil
	}
}

// FromScopeProto converts a proto-layer scope enum value to the corresponding SDK Scope.
// The protoScope argument must be one of the per-primitive proto enum types defined in
// the types package (e.g. types.SignatureScope, types.AeadScope).
// UNSPECIFIED values and unrecognised inputs return (0, false).
func FromScopeProto(protoScope any) (Scope, bool) {
	switch v := protoScope.(type) {
	case types.SignatureScope:
		switch v {
		case types.SignatureScope_SIGNATURE_SCOPE_STANDARD:
			return ScopeSignatureStandard, true
		case types.SignatureScope_SIGNATURE_SCOPE_WITH_CONTEXT:
			return ScopeSignatureWithContext, true
		case types.SignatureScope_SIGNATURE_SCOPE_PREHASHED:
			return ScopeSignaturePrehashed, true
		case types.SignatureScope_SIGNATURE_SCOPE_PREHASHED_WITH_CONTEXT:
			return ScopeSignaturePrehashedWithContext, true
		}
	case types.AeadScope:
		switch v {
		case types.AeadScope_AEAD_SCOPE_STANDARD:
			return ScopeAeadStandard, true
		case types.AeadScope_AEAD_SCOPE_DETERMINISTIC:
			return ScopeAeadDeterministic, true
		case types.AeadScope_AEAD_SCOPE_STREAMING:
			return ScopeAeadStreaming, true
		}
	case types.MacScope:
		switch v {
		case types.MacScope_MAC_SCOPE_STANDARD:
			return ScopeMacStandard, true
		case types.MacScope_MAC_SCOPE_STREAMING:
			return ScopeMacStreaming, true
		}
	case types.KemScope:
		switch v {
		case types.KemScope_KEM_SCOPE_STANDARD:
			return ScopeKemStandard, true
		case types.KemScope_KEM_SCOPE_HYBRID:
			return ScopeKemHybrid, true
		}
	case types.KeyAgreementScope:
		switch v {
		case types.KeyAgreementScope_KEY_AGREEMENT_SCOPE_STANDARD:
			return ScopeKeyAgreementStandard, true
		case types.KeyAgreementScope_KEY_AGREEMENT_SCOPE_HYBRID:
			return ScopeKeyAgreementHybrid, true
		}
	case types.KdfScope:
		switch v {
		case types.KdfScope_KDF_SCOPE_EXTRACT_EXPAND:
			return ScopeKdfExtractExpand, true
		case types.KdfScope_KDF_SCOPE_PASSWORD:
			return ScopeKdfPassword, true
		case types.KdfScope_KDF_SCOPE_AGREEMENT:
			return ScopeKdfAgreement, true
		case types.KdfScope_KDF_SCOPE_COUNTER:
			return ScopeKdfCounter, true
		case types.KdfScope_KDF_SCOPE_TLS:
			return ScopeKdfTls, true
		case types.KdfScope_KDF_SCOPE_GOST:
			return ScopeKdfGost, true
		case types.KdfScope_KDF_SCOPE_VENDOR:
			return ScopeKdfVendor, true
		}
	case types.HashScope:
		switch v {
		case types.HashScope_HASH_SCOPE_STANDARD:
			return ScopeHashStandard, true
		case types.HashScope_HASH_SCOPE_XOF:
			return ScopeHashXof, true
		}
	case types.KeyWrappingScope:
		switch v {
		case types.KeyWrappingScope_KEY_WRAPPING_SCOPE_STANDARD:
			return ScopeKeyWrappingStandard, true
		case types.KeyWrappingScope_KEY_WRAPPING_SCOPE_WITH_PADDING:
			return ScopeKeyWrappingWithPadding, true
		}
	case types.SymmetricCipherScope:
		switch v {
		case types.SymmetricCipherScope_SYMMETRIC_CIPHER_SCOPE_BLOCK:
			return ScopeSymmetricCipherBlock, true
		case types.SymmetricCipherScope_SYMMETRIC_CIPHER_SCOPE_STREAM:
			return ScopeSymmetricCipherStream, true
		}
	case types.DiskEncryptionScope:
		if v == types.DiskEncryptionScope_DISK_ENCRYPTION_SCOPE_STANDARD {
			return ScopeDiskEncryptionStandard, true
		}
	case types.GenericSecretScope:
		if v == types.GenericSecretScope_GENERIC_SECRET_SCOPE_STANDARD {
			return ScopeGenericSecretStandard, true
		}
	}
	return 0, false
}
