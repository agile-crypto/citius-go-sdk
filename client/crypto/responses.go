package crypto

import "github.com/agile-crypto/citius-api-go/gen/go/messages"

// metadataFromProto converts a proto OperationMetadata to the SDK Metadata type.
// Returns nil if m is nil.
func metadataFromProto(m *messages.OperationMetadata) *Metadata {
	if m == nil {
		return nil
	}
	return &Metadata{inner: m}
}

// ── EncryptResponse ───────────────────────────────────────────────────────────

// EncryptResponse contains the ciphertext and metadata returned by the provider after a successful encryption operation.
type EncryptResponse struct {
	inner *messages.EncryptResponse
}

func newEncryptResponse(r *messages.EncryptResponse) *EncryptResponse {
	return &EncryptResponse{inner: r}
}

// Ciphertext returns the ciphertext resulting from the encryption operation.
func (r *EncryptResponse) Ciphertext() []byte {
	return r.inner.Ciphertext
}

// Metadata returns the operation metadata produced by the provider,
// including any system-generated parameters and user context.
func (r *EncryptResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── DecryptResponse ───────────────────────────────────────────────────────────

// DecryptResponse contains the plaintext and metadata returned by the provider after a successful decryption operation.
type DecryptResponse struct {
	inner *messages.DecryptResponse
}

func newDecryptResponse(r *messages.DecryptResponse) *DecryptResponse {
	return &DecryptResponse{inner: r}
}

// Plaintext returns the plaintext resulting from the decryption operation.
func (r *DecryptResponse) Plaintext() []byte {
	return r.inner.Plaintext
}

// Metadata returns the operation metadata produced by the provider,
// including any system-generated parameters and user context.
func (r *DecryptResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── SignResponse ──────────────────────────────────────────────────────────────

// SignResponse contains the signature and metadata returned by the provider after a successful signing operation.
type SignResponse struct {
	inner *messages.SignResponse
}

func newSignResponse(r *messages.SignResponse) *SignResponse {
	return &SignResponse{inner: r}
}

// Signature returns the signature resulting from the signing operation.
func (r *SignResponse) Signature() []byte {
	return r.inner.Signature
}

// Metadata returns the operation metadata produced by the provider,
// including any system-generated parameters and user context.
func (r *SignResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── VerifyResponse ────────────────────────────────────────────────────────────

// VerifyResponse contains the verification result and metadata returned by the provider after a successful verification operation.
type VerifyResponse struct {
	inner *messages.VerifyResponse
}

func newVerifyResponse(r *messages.VerifyResponse) *VerifyResponse {
	return &VerifyResponse{inner: r}
}

// Valid reports whether the signature verified successfully.
func (r *VerifyResponse) Valid() bool {
	return r.inner.Valid
}

// Metadata returns the operation metadata produced by the provider,
// including any system-generated parameters and user context.
func (r *VerifyResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── DigestSignResponse ──────────────────────────────────────────────────────────────

// DigestSignResponse contains the signature and metadata returned by the provider after a successful digest signing operation.
type DigestSignResponse struct {
	inner *messages.DigestSignResponse
}

func newDigestSignResponse(r *messages.DigestSignResponse) *DigestSignResponse {
	return &DigestSignResponse{inner: r}
}

// Signature returns the signature resulting from the digest signing operation.
func (r *DigestSignResponse) Signature() []byte {
	return r.inner.Signature
}

// Metadata returns the operation metadata produced by the provider,
// including any system-generated parameters and user context.
func (r *DigestSignResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── DigestVerifyResponse ────────────────────────────────────────────────────────────

// DigestVerifyResponse contains the verification result and metadata returned by the provider after a successful digest verification operation.
type DigestVerifyResponse struct {
	inner *messages.DigestVerifyResponse
}

func newDigestVerifyResponse(r *messages.DigestVerifyResponse) *DigestVerifyResponse {
	return &DigestVerifyResponse{inner: r}
}

// Valid reports whether the digest signature verified successfully.
func (r *DigestVerifyResponse) Valid() bool {
	return r.inner.Valid
}

// Metadata returns the operation metadata produced by the provider,
// including any system-generated parameters and user context.
func (r *DigestVerifyResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── GenerateMACResponse ───────────────────────────────────────────────────────

// GenerateMACResponse contains the MAC and metadata returned by the provider after a successful MAC generation operation.
type GenerateMACResponse struct {
	inner *messages.GenerateMACResponse
}

func newGenerateMACResponse(r *messages.GenerateMACResponse) *GenerateMACResponse {
	return &GenerateMACResponse{inner: r}
}

// Mac returns the generated message authentication code.
func (r *GenerateMACResponse) Mac() []byte {
	return r.inner.Mac
}

// Metadata returns the operation metadata produced by the provider,
// including any system-generated parameters and user context.
func (r *GenerateMACResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── VerifyMACResponse ─────────────────────────────────────────────────────────

// VerifyMACResponse contains the verification result and metadata returned by the provider after a successful MAC verification operation.
type VerifyMACResponse struct {
	inner *messages.VerifyMACResponse
}

func newVerifyMACResponse(r *messages.VerifyMACResponse) *VerifyMACResponse {
	return &VerifyMACResponse{inner: r}
}

// Valid reports whether the MAC verified successfully.
func (r *VerifyMACResponse) Valid() bool {
	return r.inner.Valid
}

// Metadata returns the operation metadata produced by the provider,
// including any system-generated parameters and user context.
func (r *VerifyMACResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── DigestResponse ────────────────────────────────────────────────────────────

// DigestResponse contains the computed hash digest and metadata returned by the provider after a successful digest operation.
type DigestResponse struct {
	inner *messages.DigestResponse
}

func newDigestResponse(r *messages.DigestResponse) *DigestResponse {
	return &DigestResponse{inner: r}
}

// Digest returns the computed hash digest.
func (r *DigestResponse) Digest() []byte {
	return r.inner.Digest
}

// Metadata returns the operation metadata produced by the provider,
func (r *DigestResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── XofResponse ───────────────────────────────────────────────────────────────

// XofResponse contains the computed XOF result and metadata returned by the provider after a successful XOF operation.
type XofResponse struct {
	inner *messages.XofResponse
}

func newXofResponse(r *messages.XofResponse) *XofResponse {
	return &XofResponse{inner: r}
}

// Output returns the extendable output function result of the requested length.
func (r *XofResponse) Output() []byte {
	return r.inner.Output
}

// Metadata returns the operation metadata produced by the provider,
func (r *XofResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── GenerateRandomResponse ────────────────────────────────────────────────────

// GenerateRandomResponse contains the cryptographically random bytes and metadata returned by the provider after a successful random byte generation operation.
type GenerateRandomResponse struct {
	inner *messages.GenerateRandomResponse
}

func newGenerateRandomResponse(r *messages.GenerateRandomResponse) *GenerateRandomResponse {
	return &GenerateRandomResponse{inner: r}
}

// RandomBytes returns the cryptographically random bytes generated by the provider.
func (r *GenerateRandomResponse) RandomBytes() []byte {
	return r.inner.RandomBytes
}

// ProviderId returns the identifier of the provider that generated the random bytes.
func (r *GenerateRandomResponse) ProviderId() string {
	return r.inner.ProviderId
}

// Metadata returns the operation metadata produced by the provider,
func (r *GenerateRandomResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── SeedRandomResponse ────────────────────────────────────────────────────────

// SeedRandomResponse contains the result of the random seed operation and metadata returned by the provider after a successful random seed operation.
type SeedRandomResponse struct {
	inner *messages.SeedRandomResponse
}

func newSeedRandomResponse(r *messages.SeedRandomResponse) *SeedRandomResponse {
	return &SeedRandomResponse{inner: r}
}

// Success reports whether the provider accepted the seed.
func (r *SeedRandomResponse) Success() bool {
	return r.inner.Success
}

// Message returns a status message from the provider, typically set when seeding
// was ignored or rejected.
func (r *SeedRandomResponse) Message() string {
	return r.inner.Message
}
