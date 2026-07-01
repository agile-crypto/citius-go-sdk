package cryptopolicy

import (
	"time"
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
	// list policies options
	withNamePrefix string
	withPageSize   int32
	withPageToken  string

	// client options

	// Optional timeout for individual API calls; if 0, no timeout is applied on top of provided contexts.
	withTimeout time.Duration
}

func getDefaultOptions() options {
	return options{
		withNamePrefix: "",
		withPageSize:   0,
		withPageToken:  "",
		withTimeout:    0,
	}
}

// WithNamePrefix sets the prefix for filtering policies by name in ListCryptoPolicies.
func WithNamePrefix(prefix string) Option {
	return func(opts *options) {
		opts.withNamePrefix = prefix
	}
}

// WithPageSize sets the page size for pagination in ListCryptoPolicies.
func WithPageSize(size int32) Option {
	return func(opts *options) {
		opts.withPageSize = size
	}
}

// WithPageToken sets the page token for pagination in ListCryptoPolicies.
func WithPageToken(token string) Option {
	return func(opts *options) {
		opts.withPageToken = token
	}
}

// withTimeout sets an optional timeout for individual API calls; if 0, no timeout is applied on top of provided contexts.
func withTimeout(timeout time.Duration) Option {
	return func(opts *options) {
		opts.withTimeout = timeout
	}
}
