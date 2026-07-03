package common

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
	withSecurityProperties   *SecurityProperties
	withAdditionalProperties map[string]string
	// Signature-specific options
	withNonMalleable  bool
	withDeterministic bool

	// AEAD-specific options
	withNonceMisuseResistance bool

	// KeyAgreement-specific options
	withForwardSecrecy bool

	// KDF-specific options
	withMemoryHard bool // Indicates that the derived key should be memory-hard, which is a desirable property for password-based KDFs to resist brute-force attacks.
}

func getDefaultOptions() options {
	return options{
		withSecurityProperties:    nil,
		withAdditionalProperties:  nil,
		withNonMalleable:          false,
		withDeterministic:         false,
		withNonceMisuseResistance: false,
		withForwardSecrecy:        false,
		withMemoryHard:            false,
	}
}

// WithSecurityProperties sets the security properties the the request's key target
// must satisfy.
func WithSecurityProperties(s *SecurityProperties) Option {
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
		o.withNonMalleable = true
	}
}

// WithDeterministic sets the deterministic option for signature keys, indicating that the signatures produced
// by the key should be deterministic. This is relevant for certain signature schemes where deterministic signatures are desired.
func WithDeterministic() Option {
	return func(o *options) {
		o.withDeterministic = true
	}
}

// WithNonceMisuseResistance sets the nonce-misuse resistance option for AEAD keys, indicating that the key should be resistant to nonce reuse attacks.
func WithNonceMisuseResistance() Option {
	return func(o *options) {
		o.withNonceMisuseResistance = true
	}
}

// WithForwardSecrecy sets the forward secrecy option for key agreement keys, indicating that the key should provide forward secrecy.
func WithForwardSecrecy() Option {
	return func(o *options) {
		o.withForwardSecrecy = true
	}
}

// WithMemoryHard sets the memory-hard option for KDF operations, indicating that the derived key should be memory-hard.
func WithMemoryHard() Option {
	return func(o *options) {
		o.withMemoryHard = true
	}
}
