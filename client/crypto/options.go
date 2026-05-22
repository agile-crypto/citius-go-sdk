package crypto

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
}

func getDefaultOptions() options {
	return options{
		withPlaintextLength:     0,
		withTweakHigh:           0,
		withTweakBytes:          nil,
		withGenericVendorParams: nil,
		withRawVendorParams:     nil,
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
