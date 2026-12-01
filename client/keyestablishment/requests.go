package keyestablishment

import (
	"github.com/agile-crypto/citius-api-go/gen/go/messages"
	"github.com/agile-crypto/citius-api-go/gen/go/types"
)

// ── WrapKey ───────────────────────────────────────────────────────────────────

// WrapKeyRequest builds a WrapKey request. Exactly one scope param With*
// method must be called.
type WrapKeyRequest struct {
	inner *messages.WrapKeyRequest
}

func NewWrapKeyRequest(keyToWrapName, wrappingKeyName string, format types.WrapFormat) *WrapKeyRequest {
	return &WrapKeyRequest{inner: &messages.WrapKeyRequest{
		KeyToWrapName:   keyToWrapName,
		WrappingKeyName: wrappingKeyName,
		Format:          format,
	}}
}

func (r *WrapKeyRequest) WithNoParams() *WrapKeyRequest {
	r.inner.ScopeParams = &messages.WrapKeyRequest_NoParams{NoParams: &types.NoParams{}}
	return r
}

func (r *WrapKeyRequest) WithKaWrapParams(p *types.KeyAgreementWrapParams) *WrapKeyRequest {
	r.inner.ScopeParams = &messages.WrapKeyRequest_KaWrapParams{KaWrapParams: p}
	return r
}

func (r *WrapKeyRequest) WithGostWrapParams(p *types.GostWrapOperationParams) *WrapKeyRequest {
	r.inner.ScopeParams = &messages.WrapKeyRequest_GostWrapParams{GostWrapParams: p}
	return r
}

func (r *WrapKeyRequest) WithVendorParams(p *types.VendorWrapParams) *WrapKeyRequest {
	r.inner.ScopeParams = &messages.WrapKeyRequest_VendorParams{VendorParams: p}
	return r
}

func (r *WrapKeyRequest) WithUserContext(ctx map[string]string) *WrapKeyRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *WrapKeyRequest) build() *messages.WrapKeyRequest { return r.inner }

// ── UnwrapKey ─────────────────────────────────────────────────────────────────

// UnwrapKeyRequest builds an UnwrapKey request. Exactly one scope param With*
// method must be called.
type UnwrapKeyRequest struct {
	inner *messages.UnwrapKeyRequest
}

func NewUnwrapKeyRequest(
	wrappedKey []byte,
	wrappingKeyName,
	unwrappedKeyName,
	unwrappedKeyTemplateID string,
	format types.WrapFormat,
	metadata *messages.OperationMetadata,
) *UnwrapKeyRequest {
	return &UnwrapKeyRequest{inner: &messages.UnwrapKeyRequest{
		WrappedKey:             wrappedKey,
		WrappingKeyName:        wrappingKeyName,
		UnwrappedKeyName:       unwrappedKeyName,
		UnwrappedKeyTemplateId: unwrappedKeyTemplateID,
		Format:                 format,
		Metadata:               metadata,
	}}
}

func (r *UnwrapKeyRequest) WithNoParams() *UnwrapKeyRequest {
	r.inner.ScopeParams = &messages.UnwrapKeyRequest_NoParams{NoParams: &types.NoParams{}}
	return r
}

func (r *UnwrapKeyRequest) WithKaWrapParams(p *types.KeyAgreementWrapParams) *UnwrapKeyRequest {
	r.inner.ScopeParams = &messages.UnwrapKeyRequest_KaWrapParams{KaWrapParams: p}
	return r
}

func (r *UnwrapKeyRequest) WithGostWrapParams(p *types.GostWrapOperationParams) *UnwrapKeyRequest {
	r.inner.ScopeParams = &messages.UnwrapKeyRequest_GostWrapParams{GostWrapParams: p}
	return r
}

func (r *UnwrapKeyRequest) WithVendorParams(p *types.VendorWrapParams) *UnwrapKeyRequest {
	r.inner.ScopeParams = &messages.UnwrapKeyRequest_VendorParams{VendorParams: p}
	return r
}

func (r *UnwrapKeyRequest) WithUserContext(ctx map[string]string) *UnwrapKeyRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *UnwrapKeyRequest) build() *messages.UnwrapKeyRequest { return r.inner }

// ── DeriveKey ─────────────────────────────────────────────────────────────────

// DeriveKeyRequest builds a DeriveKey request. Exactly one KDF param With*
// method must be called.
type DeriveKeyRequest struct {
	inner *messages.DeriveKeyRequest
}

func NewDeriveKeyRequest(baseKeyName, derivedKeyName string) *DeriveKeyRequest {
	return &DeriveKeyRequest{inner: &messages.DeriveKeyRequest{
		BaseKeyName:    baseKeyName,
		DerivedKeyName: derivedKeyName,
	}}
}

func (r *DeriveKeyRequest) WithPolicy(policy string) *DeriveKeyRequest {
	r.inner.Policy = &policy
	return r
}

func (r *DeriveKeyRequest) WithHkdfParams(p *types.HkdfOperationParams) *DeriveKeyRequest {
	r.inner.KdfParams = &messages.DeriveKeyRequest_HkdfParams{HkdfParams: p}
	return r
}

func (r *DeriveKeyRequest) WithPbkdf2Params(p *types.Pbkdf2OperationParams) *DeriveKeyRequest {
	r.inner.KdfParams = &messages.DeriveKeyRequest_Pbkdf2Params{Pbkdf2Params: p}
	return r
}

func (r *DeriveKeyRequest) WithArgon2Params(p *types.Argon2OperationParams) *DeriveKeyRequest {
	r.inner.KdfParams = &messages.DeriveKeyRequest_Argon2Params{Argon2Params: p}
	return r
}

func (r *DeriveKeyRequest) WithEcdhParams(p *types.EcdhOperationParams) *DeriveKeyRequest {
	r.inner.KdfParams = &messages.DeriveKeyRequest_EcdhParams{EcdhParams: p}
	return r
}

func (r *DeriveKeyRequest) WithX942DhParams(p *types.X942DhOperationParams) *DeriveKeyRequest {
	r.inner.KdfParams = &messages.DeriveKeyRequest_X942DhParams{X942DhParams: p}
	return r
}

func (r *DeriveKeyRequest) WithTLSPrfParams(p *types.TlsPrfOperationParams) *DeriveKeyRequest {
	r.inner.KdfParams = &messages.DeriveKeyRequest_TlsPrfParams{TlsPrfParams: p}
	return r
}

func (r *DeriveKeyRequest) WithTLS12KdfParams(p *types.Tls12KdfOperationParams) *DeriveKeyRequest {
	r.inner.KdfParams = &messages.DeriveKeyRequest_Tls12KdfParams{Tls12KdfParams: p}
	return r
}

func (r *DeriveKeyRequest) WithSp800108Params(p *types.Sp800108OperationParams) *DeriveKeyRequest {
	r.inner.KdfParams = &messages.DeriveKeyRequest_Sp800_108Params{Sp800_108Params: p}
	return r
}

func (r *DeriveKeyRequest) WithGostKdfParams(p *types.GostKdfOperationParams) *DeriveKeyRequest {
	r.inner.KdfParams = &messages.DeriveKeyRequest_GostKdfParams{GostKdfParams: p}
	return r
}

func (r *DeriveKeyRequest) WithX3DhParams(p *types.X3DhOperationParams) *DeriveKeyRequest {
	r.inner.KdfParams = &messages.DeriveKeyRequest_X3DhParams{X3DhParams: p}
	return r
}

func (r *DeriveKeyRequest) WithVendorParams(p *types.VendorKdfParams) *DeriveKeyRequest {
	r.inner.KdfParams = &messages.DeriveKeyRequest_VendorParams{VendorParams: p}
	return r
}

func (r *DeriveKeyRequest) WithUserContext(ctx map[string]string) *DeriveKeyRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *DeriveKeyRequest) build() *messages.DeriveKeyRequest { return r.inner }

// ── KeyAgreement ──────────────────────────────────────────────────────────────

// KeyAgreementRequest builds a KeyAgreement request. Exactly one agreement
// param With* method must be called.
type KeyAgreementRequest struct {
	inner *messages.KeyAgreementRequest
}

func NewKeyAgreementRequest(privateKeyName string, peerPublicKey []byte, sharedSecretName string) *KeyAgreementRequest {
	return &KeyAgreementRequest{inner: &messages.KeyAgreementRequest{
		PrivateKeyName:   privateKeyName,
		PeerPublicKey:    peerPublicKey,
		SharedSecretName: sharedSecretName,
	}}
}

func (r *KeyAgreementRequest) WithSharedSecretTemplateID(id string) *KeyAgreementRequest {
	r.inner.SharedSecretTemplateId = id
	return r
}

func (r *KeyAgreementRequest) WithEcdhParams(p *types.EcdhOperationParams) *KeyAgreementRequest {
	r.inner.AgreementParams = &messages.KeyAgreementRequest_EcdhParams{EcdhParams: p}
	return r
}

func (r *KeyAgreementRequest) WithX942DhParams(p *types.X942DhOperationParams) *KeyAgreementRequest {
	r.inner.AgreementParams = &messages.KeyAgreementRequest_X942DhParams{X942DhParams: p}
	return r
}

func (r *KeyAgreementRequest) WithX3DhParams(p *types.X3DhOperationParams) *KeyAgreementRequest {
	r.inner.AgreementParams = &messages.KeyAgreementRequest_X3DhParams{X3DhParams: p}
	return r
}

func (r *KeyAgreementRequest) WithVendorParams(p *types.VendorKdfParams) *KeyAgreementRequest {
	r.inner.AgreementParams = &messages.KeyAgreementRequest_VendorParams{VendorParams: p}
	return r
}

func (r *KeyAgreementRequest) WithUserContext(ctx map[string]string) *KeyAgreementRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *KeyAgreementRequest) build() *messages.KeyAgreementRequest { return r.inner }

// ── EncapsulateKey ────────────────────────────────────────────────────────────

type EncapsulateKeyRequest struct {
	inner *messages.EncapsulateKeyRequest
}

func NewEncapsulateKeyRequest(recipientPublicKeyName, sharedSecretName, sharedSecretTemplateID string) *EncapsulateKeyRequest {
	return &EncapsulateKeyRequest{inner: &messages.EncapsulateKeyRequest{
		RecipientPublicKeyName: recipientPublicKeyName,
		SharedSecretName:       sharedSecretName,
		SharedSecretTemplateId: sharedSecretTemplateID,
	}}
}

func (r *EncapsulateKeyRequest) WithUserContext(ctx map[string]string) *EncapsulateKeyRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *EncapsulateKeyRequest) build() *messages.EncapsulateKeyRequest { return r.inner }

// ── DecapsulateKey ────────────────────────────────────────────────────────────

type DecapsulateKeyRequest struct {
	inner *messages.DecapsulateKeyRequest
}

func NewDecapsulateKeyRequest(
	privateKeyName string,
	ciphertext []byte,
	sharedSecretName,
	sharedSecretTemplateID string,
	metadata *messages.OperationMetadata,
) *DecapsulateKeyRequest {
	return &DecapsulateKeyRequest{inner: &messages.DecapsulateKeyRequest{
		PrivateKeyName:         privateKeyName,
		Ciphertext:             ciphertext,
		SharedSecretName:       sharedSecretName,
		SharedSecretTemplateId: sharedSecretTemplateID,
		Metadata:               metadata,
	}}
}

func (r *DecapsulateKeyRequest) WithUserContext(ctx map[string]string) *DecapsulateKeyRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *DecapsulateKeyRequest) build() *messages.DecapsulateKeyRequest { return r.inner }
