package crypto

import (
	"encoding/binary"
	"fmt"

	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/types"
	"google.golang.org/protobuf/types/known/structpb"
)

const tweakBytesLength = 16

// ── Encrypt ───────────────────────────────────────────────────────────────────

// EncryptRequest builds an Encrypt request. Exactly one scope param With*
// method must be called.
type EncryptRequest struct {
	inner *messages.EncryptRequest
}

// Creates a new EncryptRequest with the required parameters keyName and plaintext,
// ready for performing an encryption operation without additional operational parameters.
//
// Scope-specific operational parameters can be set with the With*Params methods on [EncryptRequest].
// Only one scope-specific set of parameters can be set. If multiple are set, the
// last one takes precedence.

// The method [WithUserContext] can be used to set optional user-defined context key-value pairs
// for the request, which are intended for use in logging and auditing. They are not operational
// parameters for the operation.
func NewEncryptRequest(keyName string, plaintext []byte) *EncryptRequest {
	return &EncryptRequest{
		inner: &messages.EncryptRequest{
			KeyName:     keyName,
			Plaintext:   plaintext,
			ScopeParams: &messages.EncryptRequest_NoParams{},
		},
	}
}

// Sets the parameters for AEAD encryption. AAD may by nil or empty to indicate no AAD.
//
// Available options: None
func (r *EncryptRequest) WithAeadParams(aad []byte) *EncryptRequest {
	lenPt := uint64(len(r.inner.Plaintext))
	params := &types.AeadEncryptParams{
		Aad:             aad,
		PlaintextLength: &lenPt,
	}
	r.inner.ScopeParams = &messages.EncryptRequest_AeadParams{AeadParams: params}
	return r
}

// Sets the 128-bit tweak value for XTS encryption. The tweak parameter is a 64-bit unsigned integer,
// that can be extended to a 128-bit unsigned integer with the option WithTweakHigh, where the
// high 64 bits are set to the provided value and the low 64 bits are set to the provided tweak value.
//
// Available options:
//   - WithTweakHigh(uint64): sets the high 64 bits of the tweak, with the low 64 bits set to the provided tweak value.
//   - WithTweakBytes([]byte): sets the full 128-bit tweak value directly with the provided 16-byte slice, overriding
//     any WithTweakHigh or tweak uint64 values. If the provided slice is not 16 bytes long, it will be right-padded with
//     0x00 bytes or truncated as needed.
//
// Example:
//
//	r := NewEncryptRequest("key-name", []byte("data"))
//	smallTweak := r.WithDiskEncryptionParams(42)
//	largeTweak := r.WithDiskEncryptionParams(42, WithTweakHigh(100))
func (r *EncryptRequest) WithDiskEncryptionParams(tweak uint64, opts ...Option) *EncryptRequest {
	opt := getOpts(opts...)
	tweakBytes := make([]byte, tweakBytesLength) // 0x00 bytes
	if opt.withTweakBytes != nil {
		copy(tweakBytes, opt.withTweakBytes)
	} else {
		binary.LittleEndian.PutUint64(tweakBytes, tweak)
		binary.LittleEndian.PutUint64(tweakBytes[8:], opt.withTweakHigh)
	}
	params := &types.XtsEncryptParams{Tweak: tweakBytes}
	r.inner.ScopeParams = &messages.EncryptRequest_XtsParams{XtsParams: params}
	return r
}

// Sets the label for domain separation in asymmetric encryption. The label may be nil or empty to indicate no label.
//
// Available options: None
func (r *EncryptRequest) WithAsymmetricParams(label []byte) *EncryptRequest {
	params := &types.AsymmetricEncryptParams{Label: label}
	r.inner.ScopeParams = &messages.EncryptRequest_AsymmetricParams{AsymmetricParams: params}
	return r
}

// map SDK-layer vendor parameters to the proto representation, validating the options in the process.
func vendorParamsToProto(vendor string, algorithmName string, opts ...Option) (*types.CustomOperationParams, error) {
	opt := getOpts(opts...)
	vendor0 := ""
	if len(vendor) > 0 {
		vendor0 = vendor
	}
	if len(algorithmName) == 0 {
		return nil, fmt.Errorf("algorithm name is empty")
	}
	params := &types.CustomOperationParams{
		Vendor:        vendor0,
		AlgorithmName: algorithmName,
	}
	if len(opt.withGenericVendorParams) > 0 && len(opt.withRawVendorParams) > 0 {
		return nil, fmt.Errorf("cannot use both generic and raw vendor params")
	}
	if len(opt.withGenericVendorParams) > 0 {
		pbStruct, err := structpb.NewStruct(opt.withGenericVendorParams)
		if err != nil {
			return nil, fmt.Errorf("invalid generic vendor params: %w", err)
		}
		genericParams := types.CustomOperationParams_GenericParams{
			GenericParams: pbStruct,
		}
		params.Params = &genericParams
	}
	if len(opt.withRawVendorParams) > 0 {
		params.RawParams = opt.withRawVendorParams
	}
	return params, nil
}

// Sets vendor-specific parameters for encryption. If the algorithm is not vendor-specific, then
// the vendor paramaters may be omitted (set to nil or empty). The algorithm name must be set and
// must match the algorithm backed by the request's key.
//
// Available options:
//   - WithGenericVendorParams(map\[string\]any): sets the vendor parameters with a generic map.
//     The content of the map must be serializable to JSON. Cannot be used together with WithRawVendorParams.
//   - WithRawVendorParams([]byte): sets the vendor parameters with a raw byte slice. Cannot be
//     used together with WithGenericVendorParams.
func (r *EncryptRequest) WithVendorParams(vendor string, algorithmName string, opts ...Option) (*EncryptRequest, error) {
	params, err := vendorParamsToProto(vendor, algorithmName, opts...)
	if err != nil {
		return nil, err
	}
	vendorParams := &types.VendorEncryptionParams{Params: params}
	r.inner.ScopeParams = &messages.EncryptRequest_VendorParams{VendorParams: vendorParams}
	return r, nil
}

// Sets user-defined context key-value pairs for the request. This context is intended
// for use in logging and auditing, and should not contain sensitive information.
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

// Creates a new [DecryptRequest] with the required parameters keyName, ciphertext, and metadata,
// ready for performing an encryption operation without additional operational parameters.
//
// Scope-specific operational parameters can be set with the With*Params methods on [DecryptRequest].
// Only one scope-specific set of parameters can be set. If multiple are set, the
// last one takes precedence.

// The method [WithUserContext] can be used to set optional user-defined context key-value pairs
// for the request, which are intended for use in logging and auditing. They are not operational
// parameters for the operation.
func NewDecryptRequest(keyName string, ciphertext []byte, metadata *Metadata) *DecryptRequest {
	md := &messages.OperationMetadata{}
	if metadata != nil {
		md = metadata.build()
	}
	return &DecryptRequest{
		inner: &messages.DecryptRequest{
			KeyName:     keyName,
			Ciphertext:  ciphertext,
			Metadata:    md,
			ScopeParams: &messages.DecryptRequest_NoParams{},
		},
	}
}

// Sets the parameters for AEAD decryption. AAD may be nil or empty to indicate no AAD,
// but must match the AAD used during encryption.
func (r *DecryptRequest) WithAeadParams(aad []byte) *DecryptRequest {
	r.inner.ScopeParams = &messages.DecryptRequest_AeadParams{AeadParams: &types.AeadEncryptParams{Aad: aad}}
	return r
}

// Sets the 128-bit tweak value for XTS decryption. Must match the tweak used during encryption.
// See [EncryptRequest.WithDiskEncryptionParams] for option documentation.
func (r *DecryptRequest) WithDiskEncryptionParams(tweak uint64, opts ...Option) *DecryptRequest {
	opt := getOpts(opts...)
	tweakBytes := make([]byte, tweakBytesLength)
	if opt.withTweakBytes != nil {
		copy(tweakBytes, opt.withTweakBytes)
	} else {
		binary.LittleEndian.PutUint64(tweakBytes, tweak)
		binary.LittleEndian.PutUint64(tweakBytes[8:], opt.withTweakHigh)
	}
	r.inner.ScopeParams = &messages.DecryptRequest_XtsParams{XtsParams: &types.XtsEncryptParams{Tweak: tweakBytes}}
	return r
}

// Sets the label for domain separation in asymmetric decryption. Must match the label used during encryption.
func (r *DecryptRequest) WithAsymmetricParams(label []byte) *DecryptRequest {
	r.inner.ScopeParams = &messages.DecryptRequest_AsymmetricParams{AsymmetricParams: &types.AsymmetricEncryptParams{Label: label}}
	return r
}

// Sets vendor-specific parameters for decryption. See [EncryptRequest.WithVendorParams] for option documentation.
func (r *DecryptRequest) WithVendorParams(vendor string, algorithmName string, opts ...Option) (*DecryptRequest, error) {
	params, err := vendorParamsToProto(vendor, algorithmName, opts...)
	if err != nil {
		return nil, err
	}
	r.inner.ScopeParams = &messages.DecryptRequest_VendorParams{VendorParams: &types.VendorEncryptionParams{Params: params}}
	return r, nil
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

func NewVerifyRequest(keyName string, input, signature []byte, metadata *Metadata) *VerifyRequest {
	return &VerifyRequest{inner: &messages.VerifyRequest{
		KeyName:   keyName,
		Input:     input,
		Signature: signature,
		Metadata:  metadata.build(),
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

func NewDigestVerifyRequest(keyName string, digest, signature []byte, metadata *Metadata, hashAlgorithm types.HashAlgorithm) *DigestVerifyRequest {
	return &DigestVerifyRequest{inner: &messages.DigestVerifyRequest{
		KeyName:       keyName,
		Digest:        digest,
		Signature:     signature,
		Metadata:      metadata.build(),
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

func NewVerifyMACRequest(keyName string, message, mac []byte, metadata *Metadata) *VerifyMACRequest {
	return &VerifyMACRequest{inner: &messages.VerifyMACRequest{
		KeyName:  keyName,
		Message:  message,
		Mac:      mac,
		Metadata: metadata.build(),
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
