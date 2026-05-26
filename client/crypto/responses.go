package crypto

import "github.ibm.com/citius/go-sdk/gen/go/messages"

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
