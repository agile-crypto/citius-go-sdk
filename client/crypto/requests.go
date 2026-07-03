package crypto

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.ibm.com/citius/go-sdk/client/common"
	"github.ibm.com/citius/go-sdk/client/internal/errors"
	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/types"
	"google.golang.org/protobuf/types/known/structpb"
)

const tweakBytesLength int = 16

func buildErr(requestType string, errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	msgs := make([]string, len(errs))
	for i, e := range errs {
		msgs[i] = e.Error()
	}
	return fmt.Errorf("invalid %s: %s", requestType, strings.Join(msgs, "; "))
}

func buildReqWithErr[T any](res T, requestType string, errs []error) (T, error) {
	err := buildErr(requestType, errs)
	if err != nil {
		var zero T
		return zero, err
	}
	return res, nil
}

// ── Encrypt ───────────────────────────────────────────────────────────────────

// EncryptRequest builds an Encrypt request. Exactly one scope param With*Params
// method must be called.
type EncryptRequest struct {
	inner *messages.EncryptRequest
	errs  []error
}

// Creates a new EncryptRequest with the required parameters keyName and plaintext,
// ready for performing an encryption operation without additional operational parameters.
//
// Scope-specific operational parameters can be set with the With*Params methods on [EncryptRequest].
// Only one scope-specific set of parameters can be set. If multiple are set, the
// last one takes precedence.
//
// The method [WithUserContext] can be used to set optional user-defined context key-value pairs
// for the request, which are intended for use in logging and auditing. They are not operational
// parameters for the operation.
func NewEncryptRequest(keyName string, plaintext []byte) *EncryptRequest {
	const op = "crypto.NewEncryptRequest"
	errs := []error{}
	if len(keyName) == 0 {
		err := errors.New(op, errors.CodeInvalidArgument, "key name is empty")
		errs = append(errs, err)
	}
	if len(plaintext) == 0 {
		err := errors.New(op, errors.CodeInvalidArgument, "plaintext is empty")
		errs = append(errs, err)
	}
	return &EncryptRequest{
		inner: &messages.EncryptRequest{
			KeyName:     keyName,
			Plaintext:   plaintext,
			ScopeParams: &messages.EncryptRequest_NoParams{},
		},
		errs: errs,
	}
}

// Sets the parameters for AEAD encryption. AAD may be empty (but not nil) to indicate no AAD.
//
// Available options: None
func (r *EncryptRequest) WithAeadParams(aad []byte) *EncryptRequest {
	// QUESTION: EncryptRequest work if scope is AEAD but AEAD params are not set??
	const op = "crypto.(EncryptRequest).WithAeadParams"
	if aad == nil {
		err := errors.New(op, errors.CodeInvalidArgument, "provided AAD cannot be nil; use empty slice to indicate no AAD")
		r.errs = append(r.errs, err)
		return r
	}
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

// Sets the label for domain separation in asymmetric encryption. The label may be empty (but not nil) to indicate no label.
//
// Available options: None
func (r *EncryptRequest) WithAsymmetricParams(label []byte) *EncryptRequest {
	const op = "crypto.(EncryptRequest).WithAsymmetricParams"
	if label == nil {
		err := errors.New(op, errors.CodeInvalidArgument, "provided label cannot be nil (use empty slice to indicate no label)")
		r.errs = append(r.errs, err)
		return r
	}
	params := &types.AsymmetricEncryptParams{Label: label}
	r.inner.ScopeParams = &messages.EncryptRequest_AsymmetricParams{AsymmetricParams: params}
	return r
}

// map SDK-layer vendor parameters to the proto representation, validating the options in the process.
func vendorParamsToProto(vendor string, algorithmName string, opts ...Option) (*types.CustomOperationParams, error) {
	const op = "crypto.vendorParamsToProto"
	opt := getOpts(opts...)
	vendor0 := ""
	if len(vendor) > 0 {
		vendor0 = vendor
	}
	if len(algorithmName) == 0 {
		return nil, errors.New(op, errors.CodeInvalidArgument, "algorithm name is empty")
	}
	params := &types.CustomOperationParams{
		Vendor:        vendor0,
		AlgorithmName: algorithmName,
	}
	if len(opt.withGenericVendorParams) > 0 && len(opt.withRawVendorParams) > 0 {
		return nil, errors.New(op, errors.CodeInvalidArgument, "cannot use both generic and raw vendor params")
	}
	if len(opt.withGenericVendorParams) > 0 {
		pbStruct, err := structpb.NewStruct(opt.withGenericVendorParams)
		if err != nil {
			return nil, errors.Wrap(op, err, errors.WithMessage("invalid generic vendor params"))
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
func (r *EncryptRequest) WithVendorParams(vendor string, algorithmName string, opts ...Option) *EncryptRequest {
	params, err := vendorParamsToProto(vendor, algorithmName, opts...)
	if err != nil {
		r.errs = append(r.errs, err)
		return r
	}
	vendorParams := &types.VendorEncryptionParams{Params: params}
	r.inner.ScopeParams = &messages.EncryptRequest_VendorParams{VendorParams: vendorParams}
	return r
}

// Sets user-defined context key-value pairs for the request. This context is intended
// for use in logging and auditing, and should not contain sensitive information.
func (r *EncryptRequest) WithUserContext(ctx map[string]string) *EncryptRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *EncryptRequest) build() (*messages.EncryptRequest, error) {
	return buildReqWithErr(r.inner, "encrypt request", r.errs)
}

// ── Decrypt ───────────────────────────────────────────────────────────────────

// DecryptRequest builds a Decrypt request. Exactly one scope param With*Params
// method must be called, matching the encryption scope.
type DecryptRequest struct {
	inner *messages.DecryptRequest
	errs  []error
}

// Creates a new [DecryptRequest] with the required parameters keyName, ciphertext, and metadata,
// ready for performing an encryption operation without additional operational parameters.
//
// Scope-specific operational parameters can be set with the With*Params methods on [DecryptRequest].
// Only one scope-specific set of parameters can be set. If multiple are set, the
// last one takes precedence.
//
// The method [WithUserContext] can be used to set optional user-defined context key-value pairs
// for the request, which are intended for use in logging and auditing. They are not operational
// parameters for the operation.
func NewDecryptRequest(keyName string, ciphertext []byte, metadata *Metadata) *DecryptRequest {
	const op = "crypto.NewDecryptRequest"
	errs := []error{}
	if len(keyName) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "key name is empty"))
	}
	if len(ciphertext) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "ciphertext is empty"))
	}
	if metadata == nil {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "metadata cannot be nil"))
	}
	if len(errs) > 0 {
		return &DecryptRequest{inner: &messages.DecryptRequest{}, errs: errs}
	}
	res := &DecryptRequest{
		inner: &messages.DecryptRequest{
			KeyName:     keyName,
			Ciphertext:  ciphertext,
			ScopeParams: &messages.DecryptRequest_NoParams{},
			Metadata:    metadata.build(),
		},
		errs: errs,
	}
	return res
}

// Sets the parameters for AEAD decryption. AAD may be empty (but not nil) to indicate no AAD,
// but must match the AAD used during encryption.
func (r *DecryptRequest) WithAeadParams(aad []byte) *DecryptRequest {
	const op = "crypto.(DecryptRequest).WithAeadParams"
	if aad == nil {
		err := errors.New(op, errors.CodeInvalidArgument, "provided AAD cannot be nil; use empty slice to indicate no AAD")
		r.errs = append(r.errs, err)
		return r
	}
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
	const op = "crypto.(DecryptRequest).WithAsymmetricParams"
	if label == nil {
		err := errors.New(op, errors.CodeInvalidArgument, "provided label cannot be nil (use empty slice to indicate no label)")
		r.errs = append(r.errs, err)
		return r
	}
	r.inner.ScopeParams = &messages.DecryptRequest_AsymmetricParams{AsymmetricParams: &types.AsymmetricEncryptParams{Label: label}}
	return r
}

// Sets vendor-specific parameters for decryption. See [EncryptRequest.WithVendorParams] for option documentation.
func (r *DecryptRequest) WithVendorParams(vendor string, algorithmName string, opts ...Option) *DecryptRequest {
	params, err := vendorParamsToProto(vendor, algorithmName, opts...)
	if err != nil {
		r.errs = append(r.errs, err)
		return r
	}
	r.inner.ScopeParams = &messages.DecryptRequest_VendorParams{VendorParams: &types.VendorEncryptionParams{Params: params}}
	return r
}

// Sets user-defined context key-value pairs for the request. This context is intended
// for use in logging and auditing, and should not contain sensitive information.
func (r *DecryptRequest) WithUserContext(ctx map[string]string) *DecryptRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *DecryptRequest) build() (*messages.DecryptRequest, error) {
	return buildReqWithErr(r.inner, "decrypt request", r.errs)
}

// ── Sign ──────────────────────────────────────────────────────────────────────

// SignRequest builds a Sign request. Exactly one scope param With*Params method must
// be called.
type SignRequest struct {
	inner *messages.SignRequest
	errs  []error
}

// Creates a new [SignRequest] with the required parameters keyName and input,
// ready for performing a signing operation without additional operational parameters.
//
// Scope-specific operational parameters can be set with the With*Params methods on [SignRequest].
// Only one scope-specific set of parameters can be set. If multiple are set, the
// last one takes precedence.
//
// The method [WithUserContext] can be used to set optional user-defined context key-value pairs
// for the request, which are intended for use in logging and auditing. They are not operational
// parameters for the operation.
func NewSignRequest(keyName string, input []byte) *SignRequest {
	const op = "crypto.NewSignRequest"
	errs := []error{}
	if len(keyName) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "key name is empty"))
	}
	if len(input) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "input is empty"))
	}
	return &SignRequest{
		inner: &messages.SignRequest{
			KeyName: keyName,
			Input:   input,
			ScopeParams: &messages.SignRequest_NoContext{
				NoContext: &types.NoParams{},
			},
		},
		errs: errs,
	}
}

// Sets the domain separation context for signing. The context may be empty (but not nil).
func (r *SignRequest) WithContextParams(context []byte) *SignRequest {
	const op = "crypto.(SignRequest).WithContextParams"
	if context == nil {
		err := errors.New(op, errors.CodeInvalidArgument, "provided context cannot be nil (use empty slice to indicate no context)")
		r.errs = append(r.errs, err)
		return r
	}
	r.inner.ScopeParams = &messages.SignRequest_DomainContext{
		DomainContext: &types.SignatureDomainContext{Context: context},
	}
	return r
}

// Sets vendor-specific parameters for signature. If the algorithm is not vendor-specific, then
// the vendor paramaters may be omitted (set to nil or empty). The algorithm name must be set and
// must match the algorithm backed by the request's key.
//
// Available options:
//   - WithGenericVendorParams(map\[string\]any): sets the vendor parameters with a generic map.
//     The content of the map must be serializable to JSON. Cannot be used together with WithRawVendorParams.
//   - WithRawVendorParams([]byte): sets the vendor parameters with a raw byte slice. Cannot be
//     used together with WithGenericVendorParams.
func (r *SignRequest) WithVendorParams(vendor string, algorithmName string, opts ...Option) *SignRequest {
	params, err := vendorParamsToProto(vendor, algorithmName, opts...)
	if err != nil {
		r.errs = append(r.errs, err)
		return r
	}
	r.inner.ScopeParams = &messages.SignRequest_VendorContext{
		VendorContext: &types.VendorSignatureContext{Params: params},
	}
	return r
}

// Sets user-defined context key-value pairs for the request. This context is intended
// for use in logging and auditing, and should not contain sensitive information.
func (r *SignRequest) WithUserContext(ctx map[string]string) *SignRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *SignRequest) build() (*messages.SignRequest, error) {
	return buildReqWithErr(r.inner, "sign request", r.errs)
}

// ── Verify ────────────────────────────────────────────────────────────────────

// VerifyRequest builds a Verify request. Exactly one scope param With*Params method
// must be called, matching the signing scope.
type VerifyRequest struct {
	inner *messages.VerifyRequest
	errs  []error
}

// Creates a new [VerifyRequest] with the required parameters keyName, input, signature, and metadata,
// ready for performing a signature verification operation without additional operational parameters.
//
// Scope-specific operational parameters can be set with the With*Params methods on [VerifyRequest].
// Only one scope-specific set of parameters can be set. If multiple are set, the
// last one takes precedence.
//
// The method [WithUserContext] can be used to set optional user-defined context key-value pairs
// for the request, which are intended for use in logging and auditing. They are not operational
// parameters for the operation.
func NewVerifyRequest(keyName string, input, signature []byte, metadata *Metadata) *VerifyRequest {
	const op = "crypto.NewVerifyRequest"
	errs := []error{}
	if len(keyName) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "key name is empty"))
	}
	if len(input) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "input is empty"))
	}
	if len(signature) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "signature is empty"))
	}
	if metadata == nil {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "metadata cannot be nil"))
	}
	if len(errs) > 0 {
		return &VerifyRequest{inner: &messages.VerifyRequest{}, errs: errs}
	}
	res := &VerifyRequest{
		inner: &messages.VerifyRequest{
			KeyName:   keyName,
			Input:     input,
			Signature: signature,
			ScopeParams: &messages.VerifyRequest_NoContext{
				NoContext: &types.NoParams{},
			},
			Metadata: metadata.build(),
		},
		errs: errs,
	}
	return res
}

// Sets the domain separation context for verification. Must match the context used during signing.
func (r *VerifyRequest) WithContextParams(context []byte) *VerifyRequest {
	const op = "crypto.(VerifyRequest).WithContextParams"
	if context == nil {
		err := errors.New(op, errors.CodeInvalidArgument, "provided context cannot be nil (use empty slice to indicate no context)")
		r.errs = append(r.errs, err)
		return r
	}
	r.inner.ScopeParams = &messages.VerifyRequest_DomainContext{
		DomainContext: &types.SignatureDomainContext{Context: context},
	}
	return r
}

// Sets vendor-specific parameters for verification. See [SignRequest.WithVendorParams] for option documentation.
func (r *VerifyRequest) WithVendorParams(vendor string, algorithmName string, opts ...Option) *VerifyRequest {
	params, err := vendorParamsToProto(vendor, algorithmName, opts...)
	if err != nil {
		r.errs = append(r.errs, err)
		return r
	}
	r.inner.ScopeParams = &messages.VerifyRequest_VendorContext{
		VendorContext: &types.VendorSignatureContext{Params: params},
	}
	return r
}

func (r *VerifyRequest) WithUserContext(ctx map[string]string) *VerifyRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *VerifyRequest) build() (*messages.VerifyRequest, error) {
	return buildReqWithErr(r.inner, "verify request", r.errs)
}

// ── DigestSign ────────────────────────────────────────────────────────────────

// DigestSignRequest builds a DigestSign request. Exactly one scope param
// With* method must be called.
type DigestSignRequest struct {
	inner *messages.DigestSignRequest
	errs  []error
}

// Creates a new [DigestSignRequest] with the required parameters keyName, digest, and hashAlgorithm,
// ready for performing a digest signing operation without additional operational parameters.
//
// Scope-specific operational parameters can be set with the With*Params methods on [DigestSignRequest].
// Only one scope-specific set of parameters can be set. If multiple are set, the
// last one takes precedence.
//
// The method [WithUserContext] can be used to set optional user-defined context key-value pairs
// for the request, which are intended for use in logging and auditing. They are not operational
// parameters for the operation.
//
// Available options:
//   - WithHashAlgorithmOID(string): sets the hash algorithm OID for signing, for algorithms that are not defined as part of
//     the standard set of hash algorithms. The OID must match the hash algorithm used to produce the digest. The OID must be
//     set if the hash algorithm is set to [types.HashAlgorithm_HASH_ALGORITHM_OTHER].
func NewDigestSignRequest(keyName string, digest []byte, hashAlgorithm types.HashAlgorithm, opts ...Option) *DigestSignRequest {
	const op = "crypto.NewDigestSignRequest"
	errs := []error{}
	if len(keyName) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "key name is empty"))
	}
	if len(digest) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "digest is empty"))
	}
	if hashAlgorithm == types.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "hash algorithm is unspecified"))
	}
	opt := getOpts(opts...)
	if hashAlgorithm == types.HashAlgorithm_HASH_ALGORITHM_OTHER && len(opt.withHashAlgorithmOID) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "hash algorithm OID must be set when hash algorithm is OTHER"))
	}
	return &DigestSignRequest{
		inner: &messages.DigestSignRequest{
			KeyName:       keyName,
			Digest:        digest,
			HashAlgorithm: hashAlgorithm,
			ScopeParams: &messages.DigestSignRequest_NoContext{
				NoContext: &types.NoParams{},
			},
			HashAlgorithmOid: opt.withHashAlgorithmOID,
		},
		errs: errs,
	}
}

// Sets the domain separation context for signing. The context may be empty (but not nil).
func (r *DigestSignRequest) WithContextParams(context []byte) *DigestSignRequest {
	const op = "crypto.(DigestSignRequest).WithContextParams"
	if context == nil {
		err := errors.New(op, errors.CodeInvalidArgument, "provided context cannot be nil (use empty slice to indicate no context)")
		r.errs = append(r.errs, err)
		return r
	}
	r.inner.ScopeParams = &messages.DigestSignRequest_DomainContext{
		DomainContext: &types.SignatureDomainContext{
			Context: context,
		},
	}
	return r
}

// Sets vendor-specific parameters for signature. If the algorithm is not vendor-specific, then
// the vendor paramaters may be omitted (set to nil or empty). The algorithm name must be set and
// must match the algorithm backed by the request's key.
//
// Available options:
//   - WithGenericVendorParams(map\[string\]any): sets the vendor parameters with a generic map.
//     The content of the map must be serializable to JSON. Cannot be used together with WithRawVendorParams.
//   - WithRawVendorParams([]byte): sets the vendor parameters with a raw byte slice. Cannot be
//     used together with WithGenericVendorParams.
func (r *DigestSignRequest) WithVendorParams(vendor string, algorithmName string, opts ...Option) *DigestSignRequest {
	params, err := vendorParamsToProto(vendor, algorithmName, opts...)
	if err != nil {
		r.errs = append(r.errs, err)
		return r
	}
	r.inner.ScopeParams = &messages.DigestSignRequest_VendorContext{
		VendorContext: &types.VendorSignatureContext{Params: params},
	}
	return r
}

// Sets user-defined context key-value pairs for the request. This context is intended
// for use in logging and auditing, and should not contain sensitive information.
func (r *DigestSignRequest) WithUserContext(ctx map[string]string) *DigestSignRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *DigestSignRequest) build() (*messages.DigestSignRequest, error) {
	return buildReqWithErr(r.inner, "digest sign request", r.errs)
}

// ── DigestVerify ──────────────────────────────────────────────────────────────

// DigestVerifyRequest builds a DigestVerify request. Exactly one scope param
// With* method must be called.
type DigestVerifyRequest struct {
	inner *messages.DigestVerifyRequest
	errs  []error
}

// Creates a new [DigestVerifyRequest] with the required parameters keyName, digest, signature,
// metadata, and hashAlgorithm, ready for performing a digest signing operation without additional
// operational parameters.
//
// Scope-specific operational parameters can be set with the With*Params methods on [DigestSignRequest].
// Only one scope-specific set of parameters can be set. If multiple are set, the
// last one takes precedence.
//
// Available options:
//   - WithHashAlgorithmOID(string): sets the hash algorithm OID for signing, for algorithms that are not defined as part of
//     the standard set of hash algorithms. The OID must match the hash algorithm used to produce the digest. The OID must be
//     set if the hash algorithm is set to [types.HashAlgorithm_HASH_ALGORITHM_OTHER].
//
// The method [WithUserContext] can be used to set optional user-defined context key-value pairs
// for the request, which are intended for use in logging and auditing. They are not operational
// parameters for the operation.
func NewDigestVerifyRequest(keyName string, digest, signature []byte, metadata *Metadata, hashAlgorithm types.HashAlgorithm, opts ...Option) *DigestVerifyRequest {
	const op = "crypto.NewDigestVerifyRequest"
	errs := []error{}
	if len(keyName) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "key name is empty"))
	}
	if len(digest) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "digest is empty"))
	}
	if len(signature) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "signature is empty"))
	}
	if metadata == nil {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "metadata cannot be nil"))
	}
	if hashAlgorithm == types.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "hash algorithm is unspecified"))
	}
	opt := getOpts(opts...)
	if hashAlgorithm == types.HashAlgorithm_HASH_ALGORITHM_OTHER && len(opt.withHashAlgorithmOID) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "hash algorithm OID must be set when hash algorithm is OTHER"))
	}
	if len(errs) > 0 {
		return &DigestVerifyRequest{inner: &messages.DigestVerifyRequest{}, errs: errs}
	}
	res := &DigestVerifyRequest{
		inner: &messages.DigestVerifyRequest{
			KeyName:          keyName,
			Digest:           digest,
			Signature:        signature,
			HashAlgorithm:    hashAlgorithm,
			HashAlgorithmOid: opt.withHashAlgorithmOID,
			ScopeParams: &messages.DigestVerifyRequest_NoContext{
				NoContext: &types.NoParams{},
			},
			Metadata: metadata.build(),
		},
		errs: errs,
	}
	return res
}

// Sets the domain separation context for verification. Must match the context used during signing.
func (r *DigestVerifyRequest) WithContextParams(context []byte) *DigestVerifyRequest {
	const op = "crypto.(DigestVerifyRequest).WithContextParams"
	if context == nil {
		err := errors.New(op, errors.CodeInvalidArgument, "provided context cannot be nil (use empty slice to indicate no context)")
		r.errs = append(r.errs, err)
		return r
	}
	r.inner.ScopeParams = &messages.DigestVerifyRequest_DomainContext{DomainContext: &types.SignatureDomainContext{Context: context}}
	return r
}

// Sets vendor-specific parameters for verification. See [VerifyRequest.WithVendorParams] for option documentation.
func (r *DigestVerifyRequest) WithVendorParams(vendor string, algorithmName string, opts ...Option) *DigestVerifyRequest {
	params, err := vendorParamsToProto(vendor, algorithmName, opts...)
	if err != nil {
		r.errs = append(r.errs, err)
		return r
	}
	r.inner.ScopeParams = &messages.DigestVerifyRequest_VendorContext{VendorContext: &types.VendorSignatureContext{Params: params}}
	return r
}

// Sets user-defined context key-value pairs for the request. This context is intended
// for use in logging and auditing, and should not contain sensitive information.
func (r *DigestVerifyRequest) WithUserContext(ctx map[string]string) *DigestVerifyRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *DigestVerifyRequest) build() (*messages.DigestVerifyRequest, error) {
	return buildReqWithErr(r.inner, "digest verify request", r.errs)
}

// ── GenerateMAC ───────────────────────────────────────────────────────────────

// GenerateMACRequest builds a GenerateMAC request. Exactly one scope param
// With*Params method must be called.
type GenerateMACRequest struct {
	inner *messages.GenerateMACRequest
	errs  []error
}

// Creates a new [GenerateMACRequest] with the required parameters keyName, and message
// ready for performing a MAC signing operation without additional operational parameters.
//
// Scope-specific operational parameters can be set with the With*Params methods on [GenerateMACRequest].
// Only one scope-specific set of parameters can be set. If multiple are set, the
// last one takes precedence.
//
// The method [WithUserContext] can be used to set optional user-defined context key-value pairs
// for the request, which are intended for use in logging and auditing. They are not operational
// parameters for the operation.
func NewGenerateMACRequest(keyName string, message []byte) *GenerateMACRequest {
	const op = "crypto.NewGenerateMACRequest"
	errs := []error{}
	if len(keyName) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "key name is empty"))
	}
	if len(message) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "message is empty"))
	}
	return &GenerateMACRequest{
		inner: &messages.GenerateMACRequest{
			KeyName: keyName,
			Message: message,
			ScopeParams: &messages.GenerateMACRequest_NoParams{
				NoParams: &types.NoParams{},
			},
		},
		errs: errs,
	}
}

// Sets the domain separation context for MAC generation. The context may be empty (but not nil).
// Scopes that support domain seperation: MAC_WITH_CONTEXT.
func (r *GenerateMACRequest) WithContextParams(context []byte) *GenerateMACRequest {
	const op = "crypto.(GenerateMACRequest).WithContextParams"
	if context == nil {
		err := errors.New(op, errors.CodeInvalidArgument, "provided context cannot be nil (use empty slice to indicate no context)")
		r.errs = append(r.errs, err)
		return r
	}
	r.inner.ScopeParams = &messages.GenerateMACRequest_CustomizableParams{
		CustomizableParams: &types.CustomizableMacParams{
			Customization: context,
		},
	}
	return r
}

// Sets vendor-specific parameters for MAC signature. If the algorithm is not vendor-specific, then
// the vendor paramaters may be omitted (set to nil or empty). The algorithm name must be set and
// must match the algorithm backed by the request's key.
//
// Available options:
//   - WithGenericVendorParams(map\[string\]any): sets the vendor parameters with a generic map.
//     The content of the map must be serializable to JSON. Cannot be used together with WithRawVendorParams.
//   - WithRawVendorParams([]byte): sets the vendor parameters with a raw byte slice. Cannot be
//     used together with WithGenericVendorParams.
func (r *GenerateMACRequest) WithVendorParams(vendor string, algorithmName string, opts ...Option) *GenerateMACRequest {
	params, err := vendorParamsToProto(vendor, algorithmName, opts...)
	if err != nil {
		r.errs = append(r.errs, err)
		return r
	}
	r.inner.ScopeParams = &messages.GenerateMACRequest_VendorParams{VendorParams: &types.VendorMacParams{Params: params}}
	return r
}

// Sets user-defined context key-value pairs for the request. This context is intended
// for use in logging and auditing, and should not contain sensitive information.
func (r *GenerateMACRequest) WithUserContext(ctx map[string]string) *GenerateMACRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *GenerateMACRequest) build() (*messages.GenerateMACRequest, error) {
	return buildReqWithErr(r.inner, "generate MAC request", r.errs)
}

// ── VerifyMAC ─────────────────────────────────────────────────────────────────

// VerifyMACRequest builds a VerifyMAC request. Exactly one scope param With*
// method must be called, matching the MAC generation scope.
type VerifyMACRequest struct {
	inner *messages.VerifyMACRequest
	errs  []error
}

// Creates a new [VerifyMACRequest] with the required parameters keyName, and message
// ready for performing a MAC verification operation without additional operational parameters.
//
// Scope-specific operational parameters can be set with the With*Params methods on [VerifyMACRequest].
// Only one scope-specific set of parameters can be set. If multiple are set, the
// last one takes precedence.
//
// The method [WithUserContext] can be used to set optional user-defined context key-value pairs
// for the request, which are intended for use in logging and auditing. They are not operational
// parameters for the operation.
func NewVerifyMACRequest(keyName string, message, mac []byte, metadata *Metadata) *VerifyMACRequest {
	const op = "crypto.NewVerifyMACRequest"
	errs := []error{}
	if len(keyName) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "key name is empty"))
	}
	if len(message) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "message is empty"))
	}
	if len(mac) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "MAC is empty"))
	}
	if metadata == nil {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "metadata cannot be nil"))
	}
	if len(errs) > 0 {
		return &VerifyMACRequest{inner: &messages.VerifyMACRequest{}, errs: errs}
	}
	inner := &messages.VerifyMACRequest{
		KeyName: keyName,
		Message: message,
		Mac:     mac,
		ScopeParams: &messages.VerifyMACRequest_NoParams{
			NoParams: &types.NoParams{},
		},
		Metadata: metadata.build(),
	}
	return &VerifyMACRequest{inner: inner, errs: errs}
}

// Sets vendor-specific parameters for MAC verification. See [GenerateMACRequest.WithVendorParams] for option documentation.
func (r *VerifyMACRequest) WithVendorParams(vendor string, algorithmName string, opts ...Option) *VerifyMACRequest {
	params, err := vendorParamsToProto(vendor, algorithmName, opts...)
	if err != nil {
		r.errs = append(r.errs, err)
		return r
	}
	r.inner.ScopeParams = &messages.VerifyMACRequest_VendorParams{VendorParams: &types.VendorMacParams{Params: params}}
	return r
}

// Sets user-defined context key-value pairs for the request. This context is intended
// for use in logging and auditing, and should not contain sensitive information.
func (r *VerifyMACRequest) WithUserContext(ctx map[string]string) *VerifyMACRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *VerifyMACRequest) build() (*messages.VerifyMACRequest, error) {
	return buildReqWithErr(r.inner, "verify MAC request", r.errs)
}

// ── Digest ────────────────────────────────────────────────────────────────────

// DigestRequest builds a Digest request.
type DigestRequest struct {
	data          []byte
	templateId    string
	policyName    string
	securityProps *common.SecurityProperties
	userContext   map[string]string
	errs          []error
}

// Creates a new DigestRequest with the required parameter data.
// At least one option must be set for the request to be valid.
//
// Available options:
//   - WithTemplateId(string): sets the template ID for algorithm selection.
//   - WithPolicy(string): sets the policy name for algorithm selection.
//   - WithSecurityProperties(*common.SecurityProperties): sets the minimum security requirements for algorithm selection.
func NewDigestRequest(data []byte, opts ...Option) *DigestRequest {
	const op = "crypto.NewDigestRequest"
	errs := []error{}
	if len(data) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "data is empty"))
	}
	opt := getOpts(opts...)
	if opt.withTemplateId == "" && opt.withPolicy == "" && opt.withSecurityProperties == nil {
		err := errors.New(op, errors.CodeInvalidArgument, "at least one of template ID, policy name or security properties must be set for DigestRequest")
		errs = append(errs, err)
	}
	// TODO: Update when API supports optional template IDs together with scope spec
	if opt.withTemplateId != "" && (opt.withPolicy != "" || opt.withSecurityProperties != nil) {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "template ID cannot be used together with policy name or security properties for DigestRequest"))
	}
	return &DigestRequest{
		data:          data,
		templateId:    opt.withTemplateId,
		policyName:    opt.withPolicy,
		securityProps: opt.withSecurityProperties,
		errs:          errs,
	}
}

// Sets user-defined context key-value pairs for the request. This context is intended
// for use in logging and auditing, and should not contain sensitive information.
func (r *DigestRequest) WithUserContext(ctx map[string]string) *DigestRequest {
	r.userContext = ctx
	return r
}

func (r *DigestRequest) build() (*messages.DigestRequest, error) {
	const op = "crypto.(DigestRequest).build"
	if len(r.errs) > 0 {
		return nil, buildErr(op, r.errs)
	}
	res := &messages.DigestRequest{
		Data:        r.data,
		PolicyName:  r.policyName,
		UserContext: r.userContext,
	}
	if r.templateId != "" {
		res.AlgorithmSelection = &messages.DigestRequest_TemplateId{TemplateId: r.templateId}
	} else {
		var securityProps *types.UniversalSecurityProperties
		if r.securityProps != nil {
			securityProps = r.securityProps.ToProto()
		}
		res.AlgorithmSelection = &messages.DigestRequest_ScopeSpec{
			ScopeSpec: &types.ScopeSpecification{
				ScopeSpec: &types.ScopeSpecification_Hash{
					Hash: &types.HashScopeSpec{
						Scope:    types.HashScope_HASH_SCOPE_STANDARD,
						Security: securityProps,
					},
				},
			},
		}
	}
	return res, nil
}

// ── Xof ───────────────────────────────────────────────────────────────────────

// XofRequest builds a Xof request, which is used for performing arbitrary extendable-output function computations,
// such as XOF-based hashing or KDF operations.
type XofRequest struct {
	data              []byte
	outputLengthBytes uint32
	templateId        string
	policyName        string
	securityProps     *common.SecurityProperties
	userContext       map[string]string
	errs              []error
}

// Creates a new XofRequest with the required parameter data, and output length in bytes.
// At least one option must be set for the request to be valid.
//
// Available options:
//   - WithTemplateId(string): sets the template ID for algorithm selection.
//   - WithPolicy(string): sets the policy name for algorithm selection.
//   - WithSecurityProperties(*common.SecurityProperties): sets the minimum security requirements for algorithm selection.
func NewXofRequest(data []byte, outputLengthBytes uint32, opts ...Option) *XofRequest {
	const op = "crypto.NewXofRequest"
	errs := []error{}
	opt := getOpts(opts...)
	if opt.withTemplateId == "" && opt.withPolicy == "" && opt.withSecurityProperties == nil {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "at least one of template ID, policy name or security properties must be set for XofRequest"))
		return &XofRequest{errs: errs}
	}
	// TODO: Update when API supports optional template IDs together with scope spec
	if opt.withTemplateId != "" && (opt.withPolicy != "" || opt.withSecurityProperties != nil) {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "template ID cannot be used together with policy name or security properties for XofRequest"))
		return &XofRequest{errs: errs}
	}
	return &XofRequest{
		data:              data,
		outputLengthBytes: outputLengthBytes,
		templateId:        opt.withTemplateId,
		policyName:        opt.withPolicy,
		securityProps:     opt.withSecurityProperties,
		errs:              errs,
	}
}

// Sets user-defined context key-value pairs for the request. This context is intended
// for use in logging and auditing, and should not contain sensitive information.
func (r *XofRequest) WithUserContext(ctx map[string]string) *XofRequest {
	r.userContext = ctx
	return r
}

func (r *XofRequest) build() (*messages.XofRequest, error) {
	const op = "crypto.(XofRequest).build"
	if len(r.errs) > 0 {
		return nil, buildErr(op, r.errs)
	}
	res := &messages.XofRequest{
		Data:              r.data,
		OutputLengthBytes: r.outputLengthBytes,
		PolicyName:        r.policyName,
		UserContext:       r.userContext,
	}
	if r.templateId != "" {
		res.AlgorithmSelection = &messages.XofRequest_TemplateId{TemplateId: r.templateId}
		return res, nil
	}
	var securityProps *types.UniversalSecurityProperties
	if r.securityProps != nil {
		securityProps = r.securityProps.ToProto()
	}
	res.AlgorithmSelection = &messages.XofRequest_ScopeSpec{
		ScopeSpec: &types.ScopeSpecification{
			ScopeSpec: &types.ScopeSpecification_Hash{
				Hash: &types.HashScopeSpec{
					Scope:    types.HashScope_HASH_SCOPE_XOF,
					Security: securityProps,
				},
			},
		},
	}
	return res, nil
}

// ── GenerateRandom ────────────────────────────────────────────────────────────

// GenerateRandomRequest builds a GenerateRandom request, which is used for generating random bytes.
type GenerateRandomRequest struct {
	inner *messages.GenerateRandomRequest
	errs  []error
}

// Creates a new [GenerateRandomRequest] with the required parameter numBytes.
// At least one option must be set for the request to be valid.
//
// Available options:
//   - WithProviderId(string): sets the provider ID for RNG implementation selection.
//   - WithPolicy(string): sets the policy name for algorithm selection.
func NewGenerateRandomRequest(numBytes uint32, opts ...Option) *GenerateRandomRequest {
	const op = "crypto.NewGenerateRandomRequest"
	errs := []error{}
	if numBytes == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "num bytes must be greater than 0"))
	}
	opt := getOpts(opts...)
	if opt.withProviderId == "" && opt.withPolicy == "" {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "at least one of provider ID or policy name must be set for GenerateRandomRequest"))
		return &GenerateRandomRequest{errs: errs}
	}
	return &GenerateRandomRequest{
		inner: &messages.GenerateRandomRequest{
			NumBytes:   numBytes,
			PolicyName: opt.withPolicy,
			ProviderId: opt.withProviderId,
		},
	}
}

// Sets the user-defined context key-value pairs for the request. This context is intended
// for use in logging and auditing, and should not contain sensitive information.
func (r *GenerateRandomRequest) WithUserContext(ctx map[string]string) *GenerateRandomRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *GenerateRandomRequest) build() (*messages.GenerateRandomRequest, error) {
	return buildReqWithErr(r.inner, "generate random request", r.errs)
}

// ── SeedRandom ────────────────────────────────────────────────────────────────

// SeedRandomRequest builds a SeedRandom request, which is used for seeding a random
// number generator's entropy pool.
type SeedRandomRequest struct {
	inner *messages.SeedRandomRequest
	errs  []error
}

// Creates a new [SeedRandomRequest] with the required parameter seed, and provider ID,
// ready to seed the provider RNG's entropy pool with the provided seed without additional parameters.
//
// Available options:
//   - WithPolicy(string): sets the policy name for the request, which is used for governance over seeding.
func NewSeedRandomRequest(seed []byte, providerID string, opts ...Option) *SeedRandomRequest {
	const op = "crypto.NewSeedRandomRequest"
	errs := []error{}
	if len(seed) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "seed is empty"))
	}
	if len(providerID) == 0 {
		errs = append(errs, errors.New(op, errors.CodeInvalidArgument, "provider ID is empty"))
	}
	opt := getOpts(opts...)
	return &SeedRandomRequest{
		inner: &messages.SeedRandomRequest{
			Seed:       seed,
			ProviderId: providerID,
			PolicyName: opt.withPolicy,
		},
		errs: errs,
	}
}

// Sets the user-defined context key-value pairs for the request. This context is intended
// for use in logging and auditing, and should not contain sensitive information.
func (r *SeedRandomRequest) WithUserContext(ctx map[string]string) *SeedRandomRequest {
	r.inner.UserContext = ctx
	return r
}

func (r *SeedRandomRequest) build() (*messages.SeedRandomRequest, error) {
	return buildReqWithErr(r.inner, "seed random request", r.errs)
}
