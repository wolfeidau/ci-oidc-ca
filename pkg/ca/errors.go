package ca

import (
	"errors"
	"fmt"
)

// Error codes for validation errors
const (
	ErrCodeInvalidCSRPEM       = "INVALID_CSR_PEM"
	ErrCodeInvalidCSRFormat    = "INVALID_CSR_FORMAT"
	ErrCodeInvalidCSRSignature = "INVALID_CSR_SIGNATURE"
)

// ValidationError represents a client-side validation error with a code
type ValidationError struct {
	Code    string
	Message string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// NewValidationError creates a new validation error with code and message
func NewValidationError(code, message string) error {
	return &ValidationError{
		Code:    code,
		Message: message,
	}
}

// IsValidationError checks if an error is a validation error
func IsValidationError(err error) bool {
	var validationErr *ValidationError
	return errors.As(err, &validationErr)
}

// GetValidationError extracts the ValidationError from an error chain
func GetValidationError(err error) (*ValidationError, bool) {
	var validationErr *ValidationError
	if errors.As(err, &validationErr) {
		return validationErr, true
	}
	return nil, false
}
