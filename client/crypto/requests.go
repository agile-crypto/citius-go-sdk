package crypto

import (
	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/types"
)

// ── Encrypt ───────────────────────────────────────────────────────────────────

// EncryptRequest builds an Encrypt request. Exactly one scope param With*
// method must be called.
type EncryptRequest struct {
	inner *messages.EncryptRequest
}

func NewEncryptRequest(keyName string, plaintext []byte) *EncryptRequest {
	return &EncryptRequest{inner: &messages.EncryptRequest{KeyName: keyName, Plaintext: plaintext}}
}

func (r *EncryptRequest) WithNoParams() *EncryptRequest {
	r.inner.ScopeParams = &messages.EncryptRequest_NoParams{NoParams: &types.NoParams{}}
	return r
}

func (r *EncryptRequest) WithAeadParams(p *types.AeadEncryptParams) *EncryptRequest {
	r.inner.ScopeParams = &messages.EncryptRequest_AeadParams{AeadParams: p}
	return r
}

func (r *EncryptRequest) WithXtsParams(p *types.XtsEncryptParams) *EncryptRequest {
	r.inner.ScopeParams = &messages.EncryptRequest_XtsParams{XtsParams: p}
	return r
}

func (r *EncryptRequest) WithAsymmetricParams(p *types.AsymmetricEncryptParams) *EncryptRequest {
	r.inner.ScopeParams = &messages.EncryptRequest_AsymmetricParams{AsymmetricParams: p}
	return r
}

func (r *EncryptRequest) WithVendorParams(p *types.VendorEncryptionParams) *EncryptRequest {
	r.inner.ScopeParams = &messages.EncryptRequest_VendorParams{VendorParams: p}
	return r
}

func (r *EncryptRequest) WithUserContext(ctx map[string]string) *EncryptRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *EncryptRequest) build() *messages.EncryptRequest { return r.inner }

// ── Decrypt ───────────────────────────────────────────────────────────────────

// DecryptRequest builds a Decrypt request. Exactly one scope param With*
// method must be called, matching the encryption scope.
type DecryptRequest struct {
	inner *messages.DecryptRequest
}

func NewDecryptRequest(keyName string, ciphertext []byte, metadata *messages.OperationMetadata) *DecryptRequest {
	return &DecryptRequest{inner: &messages.DecryptRequest{KeyName: keyName, Ciphertext: ciphertext, Metadata: metadata}}
}

func (r *DecryptRequest) WithNoParams() *DecryptRequest {
	r.inner.ScopeParams = &messages.DecryptRequest_NoParams{NoParams: &types.NoParams{}}
	return r
}

func (r *DecryptRequest) WithAeadParams(p *types.AeadEncryptParams) *DecryptRequest {
	r.inner.ScopeParams = &messages.DecryptRequest_AeadParams{AeadParams: p}
	return r
}

func (r *DecryptRequest) WithXtsParams(p *types.XtsEncryptParams) *DecryptRequest {
	r.inner.ScopeParams = &messages.DecryptRequest_XtsParams{XtsParams: p}
	return r
}

func (r *DecryptRequest) WithAsymmetricParams(p *types.AsymmetricEncryptParams) *DecryptRequest {
	r.inner.ScopeParams = &messages.DecryptRequest_AsymmetricParams{AsymmetricParams: p}
	return r
}

func (r *DecryptRequest) WithVendorParams(p *types.VendorEncryptionParams) *DecryptRequest {
	r.inner.ScopeParams = &messages.DecryptRequest_VendorParams{VendorParams: p}
	return r
}

func (r *DecryptRequest) WithUserContext(ctx map[string]string) *DecryptRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *DecryptRequest) build() *messages.DecryptRequest { return r.inner }

// ── Sign ──────────────────────────────────────────────────────────────────────

// SignRequest builds a Sign request. Exactly one scope param With* method must
// be called.
type SignRequest struct {
	inner *messages.SignRequest
}

func NewSignRequest(keyName string, input []byte) *SignRequest {
	return &SignRequest{inner: &messages.SignRequest{KeyName: keyName, Input: input}}
}

func (r *SignRequest) WithNoContext() *SignRequest {
	r.inner.ScopeParams = &messages.SignRequest_NoContext{NoContext: &types.NoParams{}}
	return r
}

func (r *SignRequest) WithDomainContext(ctx *types.SignatureDomainContext) *SignRequest {
	r.inner.ScopeParams = &messages.SignRequest_DomainContext{DomainContext: ctx}
	return r
}

func (r *SignRequest) WithVendorContext(ctx *types.VendorSignatureContext) *SignRequest {
	r.inner.ScopeParams = &messages.SignRequest_VendorContext{VendorContext: ctx}
	return r
}

func (r *SignRequest) WithUserContext(ctx map[string]string) *SignRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *SignRequest) build() *messages.SignRequest { return r.inner }

// ── Verify ────────────────────────────────────────────────────────────────────

// VerifyRequest builds a Verify request. Exactly one scope param With* method
// must be called, matching the signing scope.
type VerifyRequest struct {
	inner *messages.VerifyRequest
}

func NewVerifyRequest(keyName string, input, signature []byte, metadata *messages.OperationMetadata) *VerifyRequest {
	return &VerifyRequest{inner: &messages.VerifyRequest{
		KeyName:   keyName,
		Input:     input,
		Signature: signature,
		Metadata:  metadata,
	}}
}

func (r *VerifyRequest) WithNoContext() *VerifyRequest {
	r.inner.ScopeParams = &messages.VerifyRequest_NoContext{NoContext: &types.NoParams{}}
	return r
}

func (r *VerifyRequest) WithDomainContext(ctx *types.SignatureDomainContext) *VerifyRequest {
	r.inner.ScopeParams = &messages.VerifyRequest_DomainContext{DomainContext: ctx}
	return r
}

func (r *VerifyRequest) WithVendorContext(ctx *types.VendorSignatureContext) *VerifyRequest {
	r.inner.ScopeParams = &messages.VerifyRequest_VendorContext{VendorContext: ctx}
	return r
}

func (r *VerifyRequest) WithUserContext(ctx map[string]string) *VerifyRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *VerifyRequest) build() *messages.VerifyRequest { return r.inner }

// ── DigestSign ────────────────────────────────────────────────────────────────

// DigestSignRequest builds a DigestSign request. Exactly one scope param
// With* method must be called.
type DigestSignRequest struct {
	inner *messages.DigestSignRequest
}

func NewDigestSignRequest(keyName string, digest []byte, hashAlgorithm types.HashAlgorithm) *DigestSignRequest {
	return &DigestSignRequest{inner: &messages.DigestSignRequest{
		KeyName:       keyName,
		Digest:        digest,
		HashAlgorithm: hashAlgorithm,
	}}
}

func (r *DigestSignRequest) WithNoContext() *DigestSignRequest {
	r.inner.ScopeParams = &messages.DigestSignRequest_NoContext{NoContext: &types.NoParams{}}
	return r
}

func (r *DigestSignRequest) WithDomainContext(ctx *types.SignatureDomainContext) *DigestSignRequest {
	r.inner.ScopeParams = &messages.DigestSignRequest_DomainContext{DomainContext: ctx}
	return r
}

func (r *DigestSignRequest) WithVendorContext(ctx *types.VendorSignatureContext) *DigestSignRequest {
	r.inner.ScopeParams = &messages.DigestSignRequest_VendorContext{VendorContext: ctx}
	return r
}

func (r *DigestSignRequest) WithHashAlgorithmOID(oid string) *DigestSignRequest {
	r.inner.HashAlgorithmOid = oid
	return r
}

func (r *DigestSignRequest) WithUserContext(ctx map[string]string) *DigestSignRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *DigestSignRequest) build() *messages.DigestSignRequest { return r.inner }

// ── DigestVerify ──────────────────────────────────────────────────────────────

type DigestVerifyRequest struct {
	inner *messages.DigestVerifyRequest
}

func NewDigestVerifyRequest(keyName string, digest, signature []byte, metadata *messages.OperationMetadata, hashAlgorithm types.HashAlgorithm) *DigestVerifyRequest {
	return &DigestVerifyRequest{inner: &messages.DigestVerifyRequest{
		KeyName:       keyName,
		Digest:        digest,
		Signature:     signature,
		Metadata:      metadata,
		HashAlgorithm: hashAlgorithm,
	}}
}

func (r *DigestVerifyRequest) WithNoContext() *DigestVerifyRequest {
	r.inner.ScopeParams = &messages.DigestVerifyRequest_NoContext{NoContext: &types.NoParams{}}
	return r
}

func (r *DigestVerifyRequest) WithDomainContext(ctx *types.SignatureDomainContext) *DigestVerifyRequest {
	r.inner.ScopeParams = &messages.DigestVerifyRequest_DomainContext{DomainContext: ctx}
	return r
}

func (r *DigestVerifyRequest) WithVendorContext(ctx *types.VendorSignatureContext) *DigestVerifyRequest {
	r.inner.ScopeParams = &messages.DigestVerifyRequest_VendorContext{VendorContext: ctx}
	return r
}

func (r *DigestVerifyRequest) WithHashAlgorithmOID(oid string) *DigestVerifyRequest {
	r.inner.HashAlgorithmOid = oid
	return r
}

func (r *DigestVerifyRequest) WithUserContext(ctx map[string]string) *DigestVerifyRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *DigestVerifyRequest) build() *messages.DigestVerifyRequest { return r.inner }

// ── GenerateMAC ───────────────────────────────────────────────────────────────

// GenerateMACRequest builds a GenerateMAC request. Exactly one scope param
// With* method must be called.
type GenerateMACRequest struct {
	inner *messages.GenerateMACRequest
}

func NewGenerateMACRequest(keyName string, message []byte) *GenerateMACRequest {
	return &GenerateMACRequest{inner: &messages.GenerateMACRequest{KeyName: keyName, Message: message}}
}

func (r *GenerateMACRequest) WithNoParams() *GenerateMACRequest {
	r.inner.ScopeParams = &messages.GenerateMACRequest_NoParams{NoParams: &types.NoParams{}}
	return r
}

func (r *GenerateMACRequest) WithCustomizableParams(p *types.CustomizableMacParams) *GenerateMACRequest {
	r.inner.ScopeParams = &messages.GenerateMACRequest_CustomizableParams{CustomizableParams: p}
	return r
}

func (r *GenerateMACRequest) WithVendorParams(p *types.VendorMacParams) *GenerateMACRequest {
	r.inner.ScopeParams = &messages.GenerateMACRequest_VendorParams{VendorParams: p}
	return r
}

func (r *GenerateMACRequest) WithUserContext(ctx map[string]string) *GenerateMACRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *GenerateMACRequest) build() *messages.GenerateMACRequest { return r.inner }

// ── VerifyMAC ─────────────────────────────────────────────────────────────────

// VerifyMACRequest builds a VerifyMAC request. Exactly one scope param With*
// method must be called, matching the MAC generation scope.
type VerifyMACRequest struct {
	inner *messages.VerifyMACRequest
}

func NewVerifyMACRequest(keyName string, message, mac []byte, metadata *messages.OperationMetadata) *VerifyMACRequest {
	return &VerifyMACRequest{inner: &messages.VerifyMACRequest{
		KeyName:  keyName,
		Message:  message,
		Mac:      mac,
		Metadata: metadata,
	}}
}

func (r *VerifyMACRequest) WithNoParams() *VerifyMACRequest {
	r.inner.ScopeParams = &messages.VerifyMACRequest_NoParams{NoParams: &types.NoParams{}}
	return r
}

func (r *VerifyMACRequest) WithCustomizableParams(p *types.CustomizableMacParams) *VerifyMACRequest {
	r.inner.ScopeParams = &messages.VerifyMACRequest_CustomizableParams{CustomizableParams: p}
	return r
}

func (r *VerifyMACRequest) WithVendorParams(p *types.VendorMacParams) *VerifyMACRequest {
	r.inner.ScopeParams = &messages.VerifyMACRequest_VendorParams{VendorParams: p}
	return r
}

func (r *VerifyMACRequest) WithUserContext(ctx map[string]string) *VerifyMACRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *VerifyMACRequest) build() *messages.VerifyMACRequest { return r.inner }

// ── Digest ────────────────────────────────────────────────────────────────────

// DigestRequest builds a Digest request. Exactly one of WithTemplateId or
// WithScopeSpec must be called.
type DigestRequest struct {
	inner *messages.DigestRequest
}

func NewDigestRequest(data []byte) *DigestRequest {
	return &DigestRequest{inner: &messages.DigestRequest{Data: data}}
}

func (r *DigestRequest) WithTemplateId(id string) *DigestRequest {
	r.inner.AlgorithmSelection = &messages.DigestRequest_TemplateId{TemplateId: id}
	return r
}

func (r *DigestRequest) WithScopeSpec(s *types.ScopeSpecification) *DigestRequest {
	r.inner.AlgorithmSelection = &messages.DigestRequest_ScopeSpec{ScopeSpec: s}
	return r
}

func (r *DigestRequest) WithPolicyName(policy string) *DigestRequest {
	r.inner.PolicyName = policy
	return r
}

func (r *DigestRequest) WithUserContext(ctx map[string]string) *DigestRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *DigestRequest) build() *messages.DigestRequest { return r.inner }

// ── Xof ───────────────────────────────────────────────────────────────────────

// XofRequest builds an Xof request. Exactly one of WithTemplateId or
// WithScopeSpec must be called.
type XofRequest struct {
	inner *messages.XofRequest
}

func NewXofRequest(data []byte, outputLengthBytes uint32) *XofRequest {
	return &XofRequest{inner: &messages.XofRequest{Data: data, OutputLengthBytes: outputLengthBytes}}
}

func (r *XofRequest) WithTemplateId(id string) *XofRequest {
	r.inner.AlgorithmSelection = &messages.XofRequest_TemplateId{TemplateId: id}
	return r
}

func (r *XofRequest) WithScopeSpec(s *types.ScopeSpecification) *XofRequest {
	r.inner.AlgorithmSelection = &messages.XofRequest_ScopeSpec{ScopeSpec: s}
	return r
}

func (r *XofRequest) WithPolicyName(policy string) *XofRequest {
	r.inner.PolicyName = policy
	return r
}

func (r *XofRequest) WithUserContext(ctx map[string]string) *XofRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *XofRequest) build() *messages.XofRequest { return r.inner }

// ── GenerateRandom ────────────────────────────────────────────────────────────

type GenerateRandomRequest struct {
	inner *messages.GenerateRandomRequest
}

func NewGenerateRandomRequest(numBytes uint32) *GenerateRandomRequest {
	return &GenerateRandomRequest{inner: &messages.GenerateRandomRequest{NumBytes: numBytes}}
}

func (r *GenerateRandomRequest) WithProviderId(id string) *GenerateRandomRequest {
	r.inner.ProviderId = id
	return r
}

func (r *GenerateRandomRequest) WithPolicyName(policy string) *GenerateRandomRequest {
	r.inner.PolicyName = policy
	return r
}

func (r *GenerateRandomRequest) WithUserContext(ctx map[string]string) *GenerateRandomRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *GenerateRandomRequest) build() *messages.GenerateRandomRequest { return r.inner }

// ── SeedRandom ────────────────────────────────────────────────────────────────

type SeedRandomRequest struct {
	inner *messages.SeedRandomRequest
}

func NewSeedRandomRequest(seed []byte) *SeedRandomRequest {
	return &SeedRandomRequest{inner: &messages.SeedRandomRequest{Seed: seed}}
}

func (r *SeedRandomRequest) WithProviderId(id string) *SeedRandomRequest {
	r.inner.ProviderId = id
	return r
}

func (r *SeedRandomRequest) WithPolicyName(policy string) *SeedRandomRequest {
	r.inner.PolicyName = policy
	return r
}

func (r *SeedRandomRequest) WithUserContext(ctx map[string]string) *SeedRandomRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *SeedRandomRequest) build() *messages.SeedRandomRequest { return r.inner }
