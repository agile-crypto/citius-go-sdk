package crypto

import "github.ibm.com/citius/go-sdk/gen/go/api/messages"

// metadataFromProto converts a proto OperationMetadata to the SDK Metadata type.
// Returns nil if m is nil.
func metadataFromProto(m *messages.OperationMetadata) *Metadata {
	if m == nil {
		return nil
	}
	return &Metadata{inner: m}
}

// ── EncryptResponse ───────────────────────────────────────────────────────────

// EncryptResponse wraps the proto EncryptResponse with no external proto dependencies.
type EncryptResponse struct {
	inner *messages.EncryptResponse
}

func newEncryptResponse(r *messages.EncryptResponse) *EncryptResponse {
	return &EncryptResponse{inner: r}
}

func (r *EncryptResponse) Ciphertext() []byte {
	return r.inner.Ciphertext
}

func (r *EncryptResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── DecryptResponse ───────────────────────────────────────────────────────────

// DecryptResponse wraps the proto DecryptResponse with no external proto dependencies.
type DecryptResponse struct {
	inner *messages.DecryptResponse
}

func newDecryptResponse(r *messages.DecryptResponse) *DecryptResponse {
	return &DecryptResponse{inner: r}
}

func (r *DecryptResponse) Plaintext() []byte {
	return r.inner.Plaintext
}

func (r *DecryptResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── SignResponse ──────────────────────────────────────────────────────────────

// SignResponse wraps the proto SignResponse with no external proto dependencies.
type SignResponse struct {
	inner *messages.SignResponse
}

func newSignResponse(r *messages.SignResponse) *SignResponse {
	return &SignResponse{inner: r}
}

func (r *SignResponse) Signature() []byte {
	return r.inner.Signature
}

func (r *SignResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── VerifyResponse ────────────────────────────────────────────────────────────

// VerifyResponse wraps the proto VerifyResponse with no external proto dependencies.
type VerifyResponse struct {
	inner *messages.VerifyResponse
}

func newVerifyResponse(r *messages.VerifyResponse) *VerifyResponse {
	return &VerifyResponse{inner: r}
}

func (r *VerifyResponse) Valid() bool {
	return r.inner.Valid
}

func (r *VerifyResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── DigestSignResponse ──────────────────────────────────────────────────────────────

// DigestSignResponse wraps the proto DigestSignResponse with no external proto dependencies.
type DigestSignResponse struct {
	inner *messages.DigestSignResponse
}

func newDigestSignResponse(r *messages.DigestSignResponse) *DigestSignResponse {
	return &DigestSignResponse{inner: r}
}

func (r *DigestSignResponse) Signature() []byte {
	return r.inner.Signature
}

func (r *DigestSignResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── DigestVerifyResponse ────────────────────────────────────────────────────────────

// DigestVerifyResponse wraps the proto DigestVerifyResponse with no external proto dependencies.
type DigestVerifyResponse struct {
	inner *messages.DigestVerifyResponse
}

func newDigestVerifyResponse(r *messages.DigestVerifyResponse) *DigestVerifyResponse {
	return &DigestVerifyResponse{inner: r}
}

func (r *DigestVerifyResponse) Valid() bool {
	return r.inner.Valid
}

func (r *DigestVerifyResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── GenerateMACResponse ───────────────────────────────────────────────────────

// GenerateMACResponse wraps the proto GenerateMACResponse with no external proto dependencies.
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

func (r *GenerateMACResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── VerifyMACResponse ─────────────────────────────────────────────────────────

// VerifyMACResponse wraps the proto VerifyMACResponse with no external proto dependencies.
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

func (r *VerifyMACResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── DigestResponse ────────────────────────────────────────────────────────────

// DigestResponse wraps the proto DigestResponse with no external proto dependencies.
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

func (r *DigestResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── XofResponse ───────────────────────────────────────────────────────────────

// XofResponse wraps the proto XofResponse with no external proto dependencies.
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

func (r *XofResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── GenerateRandomResponse ────────────────────────────────────────────────────

// GenerateRandomResponse wraps the proto GenerateRandomResponse with no external proto dependencies.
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

func (r *GenerateRandomResponse) Metadata() *Metadata {
	return metadataFromProto(r.inner.Metadata)
}

// ── SeedRandomResponse ────────────────────────────────────────────────────────

// SeedRandomResponse wraps the proto SeedRandomResponse with no external proto dependencies.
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
