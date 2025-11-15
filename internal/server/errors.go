package server

// HTTP error codes for server errors
const (
	// 4xx Client Errors
	ErrCodeBadRequest    = "BAD_REQUEST"
	ErrCodeMissingField  = "MISSING_FIELD"
	ErrCodeUnauthorized  = "UNAUTHORIZED"
	ErrCodeMissingClaims = "MISSING_CLAIMS"

	// 5xx Server Errors
	ErrCodeInternalError       = "INTERNAL_ERROR"
	ErrCodeCertificateIssuance = "CERTIFICATE_ISSUANCE_FAILED"
)

// ErrorResponse represents a structured error response
type ErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// NewErrorResponse creates a new error response
func NewErrorResponse(code, message string) ErrorResponse {
	return ErrorResponse{
		Code:  code,
		Error: message,
	}
}
