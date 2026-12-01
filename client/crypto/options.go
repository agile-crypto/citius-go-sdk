package crypto

import (
	"time"

	"github.com/agile-crypto/citius-go-sdk/client/common"
)

func getOpts(opt ...Option) options {
	opts := getDefaultOptions()
	for _, o := range opt {
		if o != nil {
			o(&opts)
		}
	}
	return opts
}

// Option configures optional parameters for Policy or VaultRepository construction.
type Option func(*options)

type options struct {
	withPlaintextLength uint64
	withTweakHigh       uint64
	withTweakBytes      []byte

	// Vendor-specific options
	withGenericVendorParams map[string]any
	withRawVendorParams     []byte

	// keyless operations specific options
	withSecurityProperties *common.SecurityProperties
	withPolicy             string
	withTemplateID         string
	withProviderID         string
	withHashAlgorithmOID   string

	// client options

	// Optional timeout for individual API calls; if 0, no timeout is applied on top of provided contexts.
	withTimeout time.Duration
}

func getDefaultOptions() options {
	return options{
		withPlaintextLength:     0,
		withTweakHigh:           0,
		withTweakBytes:          nil,
		withGenericVendorParams: nil,
		withRawVendorParams:     nil,
		withSecurityProperties:  nil,
		withPolicy:              "",
		withTemplateID:          "",
		withProviderID:          "",
		withHashAlgorithmOID:    "",
		withTimeout:             0,
	}
}

// WithPlaintextLength sets the length of the plaintext for the operation.
func WithPlaintextLength(length uint64) Option {
	return func(o *options) {
		o.withPlaintextLength = length
	}
}

// WithTweakHigh sets the high 64 bits of the tweak for disk encryption.
func WithTweakHigh(tweakHigh uint64) Option {
	return func(o *options) {
		o.withTweakHigh = tweakHigh
	}
}

// WithTweakBytes sets the tweak bytes for disk encryption.
func WithTweakBytes(tweakBytes []byte) Option {
	return func(o *options) {
		o.withTweakBytes = tweakBytes
	}
}

// WithGenericVendorParams sets generic vendor-specific parameters for the operation.
// Params must be a valid JSON representation.
func WithGenericVendorParams(params map[string]any) Option {
	return func(o *options) {
		o.withGenericVendorParams = params
	}
}

// WithRawVendorParams sets raw vendor-specific parameters for the operation.
func WithRawVendorParams(params []byte) Option {
	return func(o *options) {
		o.withRawVendorParams = params
	}
}

// WithSecurityProperties sets the security properties for the operation,
// which may be used to select among multiple implementations of a cryptographic primitive.
func WithSecurityProperties(props *common.SecurityProperties) Option {
	return func(o *options) {
		o.withSecurityProperties = props
	}
}

// WithPolicy sets the policy name to select a specific implementation of a cryptographic primitive.
func WithPolicy(policy string) Option {
	return func(o *options) {
		o.withPolicy = policy
	}
}

// WithTemplateID sets the template ID to select a specific algorithm of a cryptographic primitive.
func WithTemplateID(id string) Option {
	return func(o *options) {
		o.withTemplateID = id
	}
}

// WithProviderID sets the provider ID to select a specific provider implementation for the operation.
func WithProviderID(id string) Option {
	return func(o *options) {
		o.withProviderID = id
	}
}

// WithHashAlgorithmOID sets the hash algorithm OID for signing, for algorithms that are not defined as part of
// the standard set of hash algorithms. The OID must match the hash algorithm used to produce the digest. The OID must be
// set if the hash algorithm is set to [types.HashAlgorithm_HASH_ALGORITHM_OTHER].
func WithHashAlgorithmOID(oid string) Option {
	return func(o *options) {
		o.withHashAlgorithmOID = oid
	}
}

// withTimeout sets a timeout for individual API calls made by the client. If not set,
// or set to 0, no timeout is applied on top of provided contexts.
// Kept package private as external configuration must come from a config file.
func withTimeout(d time.Duration) Option {
	return func(o *options) {
		o.withTimeout = d
	}
}
