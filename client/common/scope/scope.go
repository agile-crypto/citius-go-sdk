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

// scopeNames registers the unique string identifier of every defined Scope.
var scopeNames = map[Scope]string{
	SignatureStandard:             "signature_standard",
	SignatureWithContext:          "signature_with_context",
	SignaturePrehashed:            "signature_prehashed",
	SignaturePrehashedWithContext: "signature_prehashed_with_context",
	AeadStandard:                  "aead_standard",
	AeadDeterministic:             "aead_deterministic",
	AeadStreaming:                 "aead_streaming",
	MacStandard:                   "mac_standard",
	MacStreaming:                  "mac_streaming",
	KemStandard:                   "kem_standard",
	KemHybrid:                     "kem_hybrid",
	KeyAgreementStandard:          "key_agreement_standard",
	KeyAgreementHybrid:            "key_agreement_hybrid",
	KdfExtractExpand:              "kdf_extract_expand",
	KdfPassword:                   "kdf_password",
	KdfAgreement:                  "kdf_agreement",
	KdfCounter:                    "kdf_counter",
	KdfTls:                        "kdf_tls",
	KdfGost:                       "kdf_gost",
	KdfVendor:                     "kdf_vendor",
	HashStandard:                  "hash_standard",
	HashXof:                       "hash_xof",
	KeyWrappingStandard:           "key_wrapping_standard",
	KeyWrappingWithPadding:        "key_wrapping_with_padding",
	SymmetricCipherBlock:          "symmetric_cipher_block",
	SymmetricCipherStream:         "symmetric_cipher_stream",
	DiskEncryptionStandard:        "disk_encryption_standard",
	GenericSecretStandard:         "generic_secret_standard",
}

// String returns the unique string identifier for this Scope in the format
// "<primitive>_<_name>" using snake_case.
func (s Scope) String() string {
	if name, ok := scopeNames[s]; ok {
		return name
	}
	return unknownScopeStr
}

// ListScopes returns a slice of all defined Scopes, in ascending order.
func ListScopes() []Scope {
	res := make([]Scope, 0, maxScope-1)
	for s := Unknown + 1; s < maxScope; s++ {
		res = append(res, s)
	}
	return res
}

// scopeProtos registers the proto-layer enum value of every defined Scope.
var scopeProtos = map[Scope]any{
	// Signature
	SignatureStandard:             types.SignatureScope_SIGNATURE_SCOPE_STANDARD,
	SignatureWithContext:          types.SignatureScope_SIGNATURE_SCOPE_WITH_CONTEXT,
	SignaturePrehashed:            types.SignatureScope_SIGNATURE_SCOPE_PREHASHED,
	SignaturePrehashedWithContext: types.SignatureScope_SIGNATURE_SCOPE_PREHASHED_WITH_CONTEXT,
	// AEAD
	AeadStandard:      types.AeadScope_AEAD_SCOPE_STANDARD,
	AeadDeterministic: types.AeadScope_AEAD_SCOPE_DETERMINISTIC,
	AeadStreaming:     types.AeadScope_AEAD_SCOPE_STREAMING,
	// MAC
	MacStandard:  types.MacScope_MAC_SCOPE_STANDARD,
	MacStreaming: types.MacScope_MAC_SCOPE_STREAMING,
	// KEM
	KemStandard: types.KemScope_KEM_SCOPE_STANDARD,
	KemHybrid:   types.KemScope_KEM_SCOPE_HYBRID,
	// Key Agreement
	KeyAgreementStandard: types.KeyAgreementScope_KEY_AGREEMENT_SCOPE_STANDARD,
	KeyAgreementHybrid:   types.KeyAgreementScope_KEY_AGREEMENT_SCOPE_HYBRID,
	// KDF
	KdfExtractExpand: types.KdfScope_KDF_SCOPE_EXTRACT_EXPAND,
	KdfPassword:      types.KdfScope_KDF_SCOPE_PASSWORD,
	KdfAgreement:     types.KdfScope_KDF_SCOPE_AGREEMENT,
	KdfCounter:       types.KdfScope_KDF_SCOPE_COUNTER,
	KdfTls:           types.KdfScope_KDF_SCOPE_TLS,
	KdfGost:          types.KdfScope_KDF_SCOPE_GOST,
	KdfVendor:        types.KdfScope_KDF_SCOPE_VENDOR,
	// Hash
	HashStandard: types.HashScope_HASH_SCOPE_STANDARD,
	HashXof:      types.HashScope_HASH_SCOPE_XOF,
	// Key Wrapping
	KeyWrappingStandard:    types.KeyWrappingScope_KEY_WRAPPING_SCOPE_STANDARD,
	KeyWrappingWithPadding: types.KeyWrappingScope_KEY_WRAPPING_SCOPE_WITH_PADDING,
	// Symmetric Cipher
	SymmetricCipherBlock:  types.SymmetricCipherScope_SYMMETRIC_CIPHER_SCOPE_BLOCK,
	SymmetricCipherStream: types.SymmetricCipherScope_SYMMETRIC_CIPHER_SCOPE_STREAM,
	// Disk Encryption
	DiskEncryptionStandard: types.DiskEncryptionScope_DISK_ENCRYPTION_SCOPE_STANDARD,
	// Generic Secret
	GenericSecretStandard: types.GenericSecretScope_GENERIC_SECRET_SCOPE_STANDARD,
}

// ToProto returns the proto-layer enum value for this Scope.
// Because each primitive has its own proto enum type, the concrete type of the
// returned value varies; use a type switch to obtain it (e.g. types.Signature).
// Returns nil for an unknown Scope.
func (s Scope) ToProto() any {
	return scopeProtos[s]
}

// FromProto converts a proto-layer  enum value to the corresponding SDK .
// The proto argument must be one of the per-primitive proto enum types defined in
// the types package (e.g. types.Signature, types.Aead).
// UNSPECIFIED values and unrecognised inputs return (0, false).
func FromProto(proto any) (Scope, bool) {
	s, ok := scopesByProto[proto]
	return s, ok
}

// scopesByProto is the reverse index of ToProto, built once from the scope enum so
// both directions of the conversion cannot drift apart.
var scopesByProto = func() map[any]Scope {
	m := make(map[any]Scope)
	for s := Unknown + 1; s < maxScope; s++ {
		if p := s.ToProto(); p != nil {
			m[p] = s
		}
	}
	return m
}()
