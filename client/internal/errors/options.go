package errors

import "fmt"

type Option func(*options)

type options struct {
	withMessage string
	withCode    *Code
}

func getOpts(opts []Option) *options {
	o := getDefaultOptions()
	for _, opt := range opts {
		opt(o)
	}
	return o
}

func getDefaultOptions() *options {
	return &options{
		withMessage: "",
	}
}

func WithMessage(msg string, msgArgs ...any) Option {
	return func(opts *options) {
		opts.withMessage = fmt.Sprintf(msg, msgArgs...)
	}
}

// WithCode overrides the Code that [Wrap] would otherwise inherit from the wrapped error.
func WithCode(code Code) Option {
	return func(opts *options) {
		opts.withCode = &code
	}
}
