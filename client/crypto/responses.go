package crypto

import "github.ibm.com/citius/go-sdk/gen/go/messages"

// ── EncryptResponse ───────────────────────────────────────────────────────────

// EncryptResponse wraps the proto EncryptResponse with no external proto dependencies.
type EncryptResponse struct {
	inner *messages.EncryptResponse
}

func newEncryptResponse(r *messages.EncryptResponse) *EncryptResponse {
	return &EncryptResponse{inner: r}
}

func (r *EncryptResponse) GetCiphertext() []byte {
	return r.inner.Ciphertext
}

func (r *EncryptResponse) GetMetadata() *Metadata {
	if r.inner.Metadata == nil {
		return nil
	}
	return &Metadata{inner: r.inner.Metadata}
}

// ── DecryptResponse ───────────────────────────────────────────────────────────

// DecryptResponse wraps the proto DecryptResponse with no external proto dependencies.
type DecryptResponse struct {
	inner *messages.DecryptResponse
}

func newDecryptResponse(r *messages.DecryptResponse) *DecryptResponse {
	return &DecryptResponse{inner: r}
}

func (r *DecryptResponse) GetPlaintext() []byte {
	return r.inner.Plaintext
}

func (r *DecryptResponse) GetMetadata() *Metadata {
	if r.inner.Metadata == nil {
		return nil
	}
	return &Metadata{inner: r.inner.Metadata}
}
