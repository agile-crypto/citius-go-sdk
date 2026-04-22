package streamingcrypto

import (
	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/types"
)

// ── EncryptInitRequest ────────────────────────────────────────────────────────

// EncryptInitRequest builds an EncryptInit request. Exactly one scope param
// With* method must be called.
type EncryptInitRequest struct {
	inner *messages.EncryptInitRequest
}

func NewEncryptInitRequest(keyName, operationId string) *EncryptInitRequest {
	return &EncryptInitRequest{inner: &messages.EncryptInitRequest{KeyName: keyName, OperationId: operationId}}
}

func (r *EncryptInitRequest) WithNoParams() *EncryptInitRequest {
	r.inner.ScopeParams = &messages.EncryptInitRequest_NoParams{NoParams: &types.NoParams{}}
	return r
}

func (r *EncryptInitRequest) WithAeadParams(p *types.AeadEncryptParams) *EncryptInitRequest {
	r.inner.ScopeParams = &messages.EncryptInitRequest_AeadParams{AeadParams: p}
	return r
}

func (r *EncryptInitRequest) WithXtsParams(p *types.XtsEncryptParams) *EncryptInitRequest {
	r.inner.ScopeParams = &messages.EncryptInitRequest_XtsParams{XtsParams: p}
	return r
}

func (r *EncryptInitRequest) WithAsymmetricParams(p *types.AsymmetricEncryptParams) *EncryptInitRequest {
	r.inner.ScopeParams = &messages.EncryptInitRequest_AsymmetricParams{AsymmetricParams: p}
	return r
}

func (r *EncryptInitRequest) WithVendorParams(p *types.VendorEncryptionParams) *EncryptInitRequest {
	r.inner.ScopeParams = &messages.EncryptInitRequest_VendorParams{VendorParams: p}
	return r
}

func (r *EncryptInitRequest) WithUserContext(ctx map[string]string) *EncryptInitRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *EncryptInitRequest) build() *messages.EncryptInitRequest { return r.inner }

// ── DecryptInitRequest ────────────────────────────────────────────────────────

// DecryptInitRequest builds a DecryptInit request. Exactly one scope param
// With* method must be called.
type DecryptInitRequest struct {
	inner *messages.DecryptInitRequest
}

func NewDecryptInitRequest(keyName, operationId string) *DecryptInitRequest {
	return &DecryptInitRequest{inner: &messages.DecryptInitRequest{KeyName: keyName, OperationId: operationId}}
}

func (r *DecryptInitRequest) WithNoParams() *DecryptInitRequest {
	r.inner.ScopeParams = &messages.DecryptInitRequest_NoParams{NoParams: &types.NoParams{}}
	return r
}

func (r *DecryptInitRequest) WithAeadParams(p *types.AeadEncryptParams) *DecryptInitRequest {
	r.inner.ScopeParams = &messages.DecryptInitRequest_AeadParams{AeadParams: p}
	return r
}

func (r *DecryptInitRequest) WithXtsParams(p *types.XtsEncryptParams) *DecryptInitRequest {
	r.inner.ScopeParams = &messages.DecryptInitRequest_XtsParams{XtsParams: p}
	return r
}

func (r *DecryptInitRequest) WithAsymmetricParams(p *types.AsymmetricEncryptParams) *DecryptInitRequest {
	r.inner.ScopeParams = &messages.DecryptInitRequest_AsymmetricParams{AsymmetricParams: p}
	return r
}

func (r *DecryptInitRequest) WithVendorParams(p *types.VendorEncryptionParams) *DecryptInitRequest {
	r.inner.ScopeParams = &messages.DecryptInitRequest_VendorParams{VendorParams: p}
	return r
}

func (r *DecryptInitRequest) WithUserContext(ctx map[string]string) *DecryptInitRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *DecryptInitRequest) build() *messages.DecryptInitRequest { return r.inner }

// ── SignInitRequest ────────────────────────────────────────────────────────────

// SignInitRequest builds a SignInit request. Exactly one scope param With*
// method must be called.
type SignInitRequest struct {
	inner *messages.SignInitRequest
}

func NewSignInitRequest(keyName, operationId string) *SignInitRequest {
	return &SignInitRequest{inner: &messages.SignInitRequest{KeyName: keyName, OperationId: operationId}}
}

func (r *SignInitRequest) WithNoContext() *SignInitRequest {
	r.inner.ScopeParams = &messages.SignInitRequest_NoContext{NoContext: &types.NoParams{}}
	return r
}

func (r *SignInitRequest) WithDomainContext(ctx *types.SignatureDomainContext) *SignInitRequest {
	r.inner.ScopeParams = &messages.SignInitRequest_DomainContext{DomainContext: ctx}
	return r
}

func (r *SignInitRequest) WithVendorContext(ctx *types.VendorSignatureContext) *SignInitRequest {
	r.inner.ScopeParams = &messages.SignInitRequest_VendorContext{VendorContext: ctx}
	return r
}

func (r *SignInitRequest) WithUserContext(ctx map[string]string) *SignInitRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *SignInitRequest) build() *messages.SignInitRequest { return r.inner }

// ── VerifyInitRequest ─────────────────────────────────────────────────────────

// VerifyInitRequest builds a VerifyInit request. Exactly one scope param With*
// method must be called.
type VerifyInitRequest struct {
	inner *messages.VerifyInitRequest
}

func NewVerifyInitRequest(keyName, operationId string) *VerifyInitRequest {
	return &VerifyInitRequest{inner: &messages.VerifyInitRequest{KeyName: keyName, OperationId: operationId}}
}

func (r *VerifyInitRequest) WithNoContext() *VerifyInitRequest {
	r.inner.ScopeParams = &messages.VerifyInitRequest_NoContext{NoContext: &types.NoParams{}}
	return r
}

func (r *VerifyInitRequest) WithDomainContext(ctx *types.SignatureDomainContext) *VerifyInitRequest {
	r.inner.ScopeParams = &messages.VerifyInitRequest_DomainContext{DomainContext: ctx}
	return r
}

func (r *VerifyInitRequest) WithVendorContext(ctx *types.VendorSignatureContext) *VerifyInitRequest {
	r.inner.ScopeParams = &messages.VerifyInitRequest_VendorContext{VendorContext: ctx}
	return r
}

func (r *VerifyInitRequest) WithUserContext(ctx map[string]string) *VerifyInitRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *VerifyInitRequest) build() *messages.VerifyInitRequest { return r.inner }

// ── DigestInitRequest ─────────────────────────────────────────────────────────

// DigestInitRequest builds a DigestInit request. Exactly one of WithTemplateId
// or WithScopeSpec must be called.
type DigestInitRequest struct {
	inner *messages.DigestInitRequest
}

func NewDigestInitRequest(operationId string) *DigestInitRequest {
	return &DigestInitRequest{inner: &messages.DigestInitRequest{OperationId: operationId}}
}

func (r *DigestInitRequest) WithTemplateId(id string) *DigestInitRequest {
	r.inner.AlgorithmSelection = &messages.DigestInitRequest_TemplateId{TemplateId: id}
	return r
}

func (r *DigestInitRequest) WithScopeSpec(s *types.ScopeSpecification) *DigestInitRequest {
	r.inner.AlgorithmSelection = &messages.DigestInitRequest_ScopeSpec{ScopeSpec: s}
	return r
}

func (r *DigestInitRequest) WithPolicyName(policy string) *DigestInitRequest {
	r.inner.PolicyName = policy
	return r
}

func (r *DigestInitRequest) WithUserContext(ctx map[string]string) *DigestInitRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *DigestInitRequest) build() *messages.DigestInitRequest { return r.inner }

// ── XofInitRequest ────────────────────────────────────────────────────────────

// XofInitRequest builds an XofInit request. Exactly one of WithTemplateId or
// WithScopeSpec must be called.
type XofInitRequest struct {
	inner *messages.XofInitRequest
}

func NewXofInitRequest(operationId string, outputLengthBytes uint32) *XofInitRequest {
	return &XofInitRequest{inner: &messages.XofInitRequest{OperationId: operationId, OutputLengthBytes: outputLengthBytes}}
}

func (r *XofInitRequest) WithTemplateId(id string) *XofInitRequest {
	r.inner.AlgorithmSelection = &messages.XofInitRequest_TemplateId{TemplateId: id}
	return r
}

func (r *XofInitRequest) WithScopeSpec(s *types.ScopeSpecification) *XofInitRequest {
	r.inner.AlgorithmSelection = &messages.XofInitRequest_ScopeSpec{ScopeSpec: s}
	return r
}

func (r *XofInitRequest) WithPolicyName(policy string) *XofInitRequest {
	r.inner.PolicyName = policy
	return r
}

func (r *XofInitRequest) WithUserContext(ctx map[string]string) *XofInitRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *XofInitRequest) build() *messages.XofInitRequest { return r.inner }

// ── EncryptMessageInitRequest ─────────────────────────────────────────────────

// EncryptMessageInitRequest builds an EncryptMessageInit request. Exactly one
// scope param With* method must be called.
type EncryptMessageInitRequest struct {
	inner *messages.EncryptMessageInitRequest
}

func NewEncryptMessageInitRequest(keyName, operationId string) *EncryptMessageInitRequest {
	return &EncryptMessageInitRequest{inner: &messages.EncryptMessageInitRequest{KeyName: keyName, OperationId: operationId}}
}

func (r *EncryptMessageInitRequest) WithNoParams() *EncryptMessageInitRequest {
	r.inner.ScopeParams = &messages.EncryptMessageInitRequest_NoParams{NoParams: &types.NoParams{}}
	return r
}

func (r *EncryptMessageInitRequest) WithAeadParams(p *types.AeadEncryptParams) *EncryptMessageInitRequest {
	r.inner.ScopeParams = &messages.EncryptMessageInitRequest_AeadParams{AeadParams: p}
	return r
}

func (r *EncryptMessageInitRequest) WithXtsParams(p *types.XtsEncryptParams) *EncryptMessageInitRequest {
	r.inner.ScopeParams = &messages.EncryptMessageInitRequest_XtsParams{XtsParams: p}
	return r
}

func (r *EncryptMessageInitRequest) WithAsymmetricParams(p *types.AsymmetricEncryptParams) *EncryptMessageInitRequest {
	r.inner.ScopeParams = &messages.EncryptMessageInitRequest_AsymmetricParams{AsymmetricParams: p}
	return r
}

func (r *EncryptMessageInitRequest) WithVendorParams(p *types.VendorEncryptionParams) *EncryptMessageInitRequest {
	r.inner.ScopeParams = &messages.EncryptMessageInitRequest_VendorParams{VendorParams: p}
	return r
}

func (r *EncryptMessageInitRequest) WithUserContext(ctx map[string]string) *EncryptMessageInitRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *EncryptMessageInitRequest) build() *messages.EncryptMessageInitRequest { return r.inner }

// ── DecryptMessageInitRequest ─────────────────────────────────────────────────

// DecryptMessageInitRequest builds a DecryptMessageInit request. Exactly one
// scope param With* method must be called.
type DecryptMessageInitRequest struct {
	inner *messages.DecryptMessageInitRequest
}

func NewDecryptMessageInitRequest(keyName, operationId string) *DecryptMessageInitRequest {
	return &DecryptMessageInitRequest{inner: &messages.DecryptMessageInitRequest{KeyName: keyName, OperationId: operationId}}
}

func (r *DecryptMessageInitRequest) WithNoParams() *DecryptMessageInitRequest {
	r.inner.ScopeParams = &messages.DecryptMessageInitRequest_NoParams{NoParams: &types.NoParams{}}
	return r
}

func (r *DecryptMessageInitRequest) WithAeadParams(p *types.AeadEncryptParams) *DecryptMessageInitRequest {
	r.inner.ScopeParams = &messages.DecryptMessageInitRequest_AeadParams{AeadParams: p}
	return r
}

func (r *DecryptMessageInitRequest) WithXtsParams(p *types.XtsEncryptParams) *DecryptMessageInitRequest {
	r.inner.ScopeParams = &messages.DecryptMessageInitRequest_XtsParams{XtsParams: p}
	return r
}

func (r *DecryptMessageInitRequest) WithAsymmetricParams(p *types.AsymmetricEncryptParams) *DecryptMessageInitRequest {
	r.inner.ScopeParams = &messages.DecryptMessageInitRequest_AsymmetricParams{AsymmetricParams: p}
	return r
}

func (r *DecryptMessageInitRequest) WithVendorParams(p *types.VendorEncryptionParams) *DecryptMessageInitRequest {
	r.inner.ScopeParams = &messages.DecryptMessageInitRequest_VendorParams{VendorParams: p}
	return r
}

func (r *DecryptMessageInitRequest) WithUserContext(ctx map[string]string) *DecryptMessageInitRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *DecryptMessageInitRequest) build() *messages.DecryptMessageInitRequest { return r.inner }

// ── SignMessageInitRequest ────────────────────────────────────────────────────

// SignMessageInitRequest builds a SignMessageInit request. Exactly one scope
// param With* method must be called.
type SignMessageInitRequest struct {
	inner *messages.SignMessageInitRequest
}

func NewSignMessageInitRequest(keyName, operationId string) *SignMessageInitRequest {
	return &SignMessageInitRequest{inner: &messages.SignMessageInitRequest{KeyName: keyName, OperationId: operationId}}
}

func (r *SignMessageInitRequest) WithNoContext() *SignMessageInitRequest {
	r.inner.ScopeParams = &messages.SignMessageInitRequest_NoContext{NoContext: &types.NoParams{}}
	return r
}

func (r *SignMessageInitRequest) WithDomainContext(ctx *types.SignatureDomainContext) *SignMessageInitRequest {
	r.inner.ScopeParams = &messages.SignMessageInitRequest_DomainContext{DomainContext: ctx}
	return r
}

func (r *SignMessageInitRequest) WithVendorContext(ctx *types.VendorSignatureContext) *SignMessageInitRequest {
	r.inner.ScopeParams = &messages.SignMessageInitRequest_VendorContext{VendorContext: ctx}
	return r
}

func (r *SignMessageInitRequest) WithUserContext(ctx map[string]string) *SignMessageInitRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *SignMessageInitRequest) build() *messages.SignMessageInitRequest { return r.inner }

// ── VerifyMessageInitRequest ──────────────────────────────────────────────────

// VerifyMessageInitRequest builds a VerifyMessageInit request. Exactly one
// scope param With* method must be called.
type VerifyMessageInitRequest struct {
	inner *messages.VerifyMessageInitRequest
}

func NewVerifyMessageInitRequest(keyName, operationId string) *VerifyMessageInitRequest {
	return &VerifyMessageInitRequest{inner: &messages.VerifyMessageInitRequest{KeyName: keyName, OperationId: operationId}}
}

func (r *VerifyMessageInitRequest) WithNoContext() *VerifyMessageInitRequest {
	r.inner.ScopeParams = &messages.VerifyMessageInitRequest_NoContext{NoContext: &types.NoParams{}}
	return r
}

func (r *VerifyMessageInitRequest) WithDomainContext(ctx *types.SignatureDomainContext) *VerifyMessageInitRequest {
	r.inner.ScopeParams = &messages.VerifyMessageInitRequest_DomainContext{DomainContext: ctx}
	return r
}

func (r *VerifyMessageInitRequest) WithVendorContext(ctx *types.VendorSignatureContext) *VerifyMessageInitRequest {
	r.inner.ScopeParams = &messages.VerifyMessageInitRequest_VendorContext{VendorContext: ctx}
	return r
}

func (r *VerifyMessageInitRequest) WithUserContext(ctx map[string]string) *VerifyMessageInitRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *VerifyMessageInitRequest) build() *messages.VerifyMessageInitRequest { return r.inner }

// ── Single-shot message requests ──────────────────────────────────────────────

type EncryptMessageRequest struct {
	inner *messages.EncryptMessageRequest
}

func NewEncryptMessageRequest(keyName string, plaintext []byte) *EncryptMessageRequest {
	return &EncryptMessageRequest{inner: &messages.EncryptMessageRequest{KeyName: keyName, Plaintext: plaintext}}
}

func (r *EncryptMessageRequest) WithAssociatedData(ad []byte) *EncryptMessageRequest {
	r.inner.AssociatedData = ad
	return r
}

func (r *EncryptMessageRequest) WithUserContext(ctx map[string]string) *EncryptMessageRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *EncryptMessageRequest) build() *messages.EncryptMessageRequest { return r.inner }

type DecryptMessageRequest struct {
	inner *messages.DecryptMessageRequest
}

func NewDecryptMessageRequest(keyName string, ciphertext []byte) *DecryptMessageRequest {
	return &DecryptMessageRequest{inner: &messages.DecryptMessageRequest{KeyName: keyName, Ciphertext: ciphertext}}
}

func (r *DecryptMessageRequest) WithAssociatedData(ad []byte) *DecryptMessageRequest {
	r.inner.AssociatedData = ad
	return r
}

func (r *DecryptMessageRequest) WithUserContext(ctx map[string]string) *DecryptMessageRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *DecryptMessageRequest) build() *messages.DecryptMessageRequest { return r.inner }

type SignMessageRequest struct {
	inner *messages.SignMessageRequest
}

func NewSignMessageRequest(keyName string, message []byte) *SignMessageRequest {
	return &SignMessageRequest{inner: &messages.SignMessageRequest{KeyName: keyName, Message: message}}
}

func (r *SignMessageRequest) WithUserContext(ctx map[string]string) *SignMessageRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *SignMessageRequest) build() *messages.SignMessageRequest { return r.inner }

type VerifyMessageRequest struct {
	inner *messages.VerifyMessageRequest
}

func NewVerifyMessageRequest(keyName string, message, signature []byte) *VerifyMessageRequest {
	return &VerifyMessageRequest{inner: &messages.VerifyMessageRequest{
		KeyName:   keyName,
		Message:   message,
		Signature: signature,
	}}
}

func (r *VerifyMessageRequest) WithUserContext(ctx map[string]string) *VerifyMessageRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *VerifyMessageRequest) build() *messages.VerifyMessageRequest { return r.inner }

// ── Hybrid streaming operation requests ───────────────────────────────────────

type DigestEncryptUpdateRequest struct {
	inner *messages.DigestEncryptUpdateRequest
}

func NewDigestEncryptUpdateRequest(digestOpId, encryptOpId string, chunk []byte) *DigestEncryptUpdateRequest {
	return &DigestEncryptUpdateRequest{inner: &messages.DigestEncryptUpdateRequest{
		DigestOperationId:  digestOpId,
		EncryptOperationId: encryptOpId,
		PlaintextChunk:     chunk,
	}}
}

func (r *DigestEncryptUpdateRequest) build() *messages.DigestEncryptUpdateRequest { return r.inner }

type DecryptDigestUpdateRequest struct {
	inner *messages.DecryptDigestUpdateRequest
}

func NewDecryptDigestUpdateRequest(decryptOpId, digestOpId string, chunk []byte) *DecryptDigestUpdateRequest {
	return &DecryptDigestUpdateRequest{inner: &messages.DecryptDigestUpdateRequest{
		DecryptOperationId: decryptOpId,
		DigestOperationId:  digestOpId,
		CiphertextChunk:    chunk,
	}}
}

func (r *DecryptDigestUpdateRequest) build() *messages.DecryptDigestUpdateRequest { return r.inner }

type SignEncryptUpdateRequest struct {
	inner *messages.SignEncryptUpdateRequest
}

func NewSignEncryptUpdateRequest(signOpId, encryptOpId string, chunk []byte) *SignEncryptUpdateRequest {
	return &SignEncryptUpdateRequest{inner: &messages.SignEncryptUpdateRequest{
		SignOperationId:    signOpId,
		EncryptOperationId: encryptOpId,
		PlaintextChunk:     chunk,
	}}
}

func (r *SignEncryptUpdateRequest) build() *messages.SignEncryptUpdateRequest { return r.inner }

type DecryptVerifyUpdateRequest struct {
	inner *messages.DecryptVerifyUpdateRequest
}

func NewDecryptVerifyUpdateRequest(decryptOpId, verifyOpId string, chunk []byte) *DecryptVerifyUpdateRequest {
	return &DecryptVerifyUpdateRequest{inner: &messages.DecryptVerifyUpdateRequest{
		DecryptOperationId: decryptOpId,
		VerifyOperationId:  verifyOpId,
		CiphertextChunk:    chunk,
	}}
}

func (r *DecryptVerifyUpdateRequest) build() *messages.DecryptVerifyUpdateRequest { return r.inner }
