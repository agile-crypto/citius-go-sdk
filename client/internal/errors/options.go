package errors

type Option func(*options)

type options struct {
	withMessage string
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

func WithMessage(msg string) Option {
	return func(opts *options) {
		opts.withMessage = msg
	}
}
