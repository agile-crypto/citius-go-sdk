package errors

import (
	stderrs "errors"
	"fmt"
)

type Code int

const (
	CodeInternal           Code = iota // 0 — unexpected internal error
	CodeInvalidArgument                // 1 — caller provided invalid input
	CodeNotFound                       // 2 — generic not-found (use specific variants below)
	CodeKeyNotFound                    // 3
	CodeNotImplemented                 // 9 — stub / future feature
	CodeUnauthenticated                // 10 — missing / invalid credentials
	CodeFailedPrecondition             // 13 — lifecycle / state precondition not met
	CodeInvalidConfig                  // SDK configuration is malformed or inconsistent
)

type Op string

// Error is the core's structured error type.
type Error struct {
	Op      Op
	Code    Code
	Message string
	Wrapped error
}

// New creates a new Error. ctx is reserved for future tracing instrumentation.
func New(op Op, code Code, msg string, msgArgs ...any) *Error {
	return &Error{Op: op, Code: code, Message: fmt.Sprintf(msg, msgArgs...)}
}

// Wrap wraps an existing error, inheriting its Code if it is an *Error.
// Returns nil if err is nil.
func Wrap(op Op, err error, opts ...Option) *Error {
	if err == nil {
		return nil
	}
	code := CodeInternal
	var e *Error
	if As(err, &e) {
		code = e.Code
	}
	opt := getOpts(opts)
	if opt.withCode != nil {
		code = *opt.withCode
	}
	return &Error{Op: op, Code: code, Message: opt.withMessage, Wrapped: err}
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e.Wrapped != nil {
		if e.Message != "" {
			return fmt.Sprintf("%s: %s: %v", e.Op, e.Message, e.Wrapped)
		}
		return fmt.Sprintf("%s: %v", e.Op, e.Wrapped)
	}
	return fmt.Sprintf("%s: %s", e.Op, e.Message)
}

// Unwrap returns the wrapped error for errors.Is / errors.As chaining.
func (e *Error) Unwrap() error {
	return e.Wrapped
}

// As is a convenience alias for the stdlib errors.As, typed to *Error.
func As(err error, target **Error) bool {
	// Use the stdlib function directly to avoid an import cycle.
	// This is the only place in internal/errors that touches stdlib errors.
	return stderrs.As(err, target)
}

// Is is a convenience alias for the stdlib errors.Is.
// It reports whether any error in err's chain matches target.
func Is(err, target error) bool {
	return stderrs.Is(err, target)
}
