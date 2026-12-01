package keymanagement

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
	// Client options

	// Optional timeout for individual API calls; if 0, no timeout is applied on top of provided contexts.
	withTimeout time.Duration

	// Request options

	withSecurityProperties   *common.SecurityProperties
	withAdditionalProperties map[string]string
	// Signature-specific options
	withNonMalleable  *bool
	withDeterministic *bool

	// AEAD-specific options
	withNonceMisuseResistance *bool

	// KeyAgreement-specific options
	withForwardSecrecy *bool

	// KDF-specific options
	withMemoryHard *bool // Indicates that the derived key should be memory-hard, which is a desirable property for password-based KDFs to resist brute-force attacks.
}

func getDefaultOptions() options {
	return options{
		withTimeout:               0,
		withSecurityProperties:    nil,
		withAdditionalProperties:  nil,
		withNonMalleable:          nil,
		withDeterministic:         nil,
		withNonceMisuseResistance: nil,
		withForwardSecrecy:        nil,
		withMemoryHard:            nil,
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

// WithSecurityProperties sets the security properties the the request's key target
// must satisfy.
func WithSecurityProperties(s *common.SecurityProperties) Option {
	return func(o *options) {
		o.withSecurityProperties = s
	}
}

// WithAdditionalProperties sets additional properties (eg. vendor-specific) to be sent with the request.
func WithAdditionalProperties(props map[string]string) Option {
	return func(o *options) {
		o.withAdditionalProperties = props
	}
}

// WithNonMalleable sets the non-malleable option for signature keys, indicating that the signatures produced
// by the key should be non-malleable. This is relevant for certain signature schemes where malleability is a concern.
func WithNonMalleable() Option {
	return func(o *options) {
		nonMalleable := true
		o.withNonMalleable = &nonMalleable
	}
}

// WithDeterministic sets the deterministic option for signature keys, indicating that the signatures produced
// by the key should be deterministic. This is relevant for certain signature schemes where deterministic signatures are desired.
func WithDeterministic() Option {
	return func(o *options) {
		deterministic := true
		o.withDeterministic = &deterministic
	}
}

// WithNonceMisuseResistance sets the nonce-misuse resistance option for AEAD keys, indicating that the key should be resistant to nonce reuse attacks.
func WithNonceMisuseResistance() Option {
	return func(o *options) {
		nonceMisuseResistance := true
		o.withNonceMisuseResistance = &nonceMisuseResistance
	}
}

// WithForwardSecrecy sets the forward secrecy option for key agreement keys, indicating that the key should provide forward secrecy.
func WithForwardSecrecy() Option {
	return func(o *options) {
		forwardSecrecy := true
		o.withForwardSecrecy = &forwardSecrecy
	}
}

// WithMemoryHard sets the memory-hard option for KDF operations, indicating that the derived key should be memory-hard.
func WithMemoryHard() Option {
	return func(o *options) {
		memoryHard := true
		o.withMemoryHard = &memoryHard
	}
}
