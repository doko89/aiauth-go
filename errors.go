package aiauth

import (
	"errors"
	"fmt"
)

// Sentinel errors. Use errors.Is to test for them; most are wrapped with context.
var (
	// ErrNotLoggedIn means no stored credential exists and no environment fallback is set.
	ErrNotLoggedIn = errors.New("not logged in")
	// ErrUnknownProvider means the provider ID is not registered with the Manager.
	ErrUnknownProvider = errors.New("unknown provider")
	// ErrReloginRequired means the stored credential can no longer be renewed and the user must log in again.
	ErrReloginRequired = errors.New("login required again")
	// ErrInvalidGrant is returned by a token endpoint that rejected the refresh or code grant.
	ErrInvalidGrant = errors.New("invalid_grant")
	// ErrLoginCancelled means the login was cancelled through its context.
	ErrLoginCancelled = errors.New("login cancelled")
	// ErrDeviceTimeout means the user did not finish a device-code login before it expired.
	ErrDeviceTimeout = errors.New("device flow timed out")
	// ErrCallbackUnavailable means no local callback port could be bound for a browser login.
	ErrCallbackUnavailable = errors.New("callback port unavailable")
	// ErrSubscriptionInactive means the account has no active subscription.
	ErrSubscriptionInactive = errors.New("subscription inactive")
	// ErrSubscriptionRequired means the account must complete a payment before an API key is issued.
	ErrSubscriptionRequired = errors.New("subscription payment required")
	// ErrUnsupported means the provider does not offer the requested login method.
	ErrUnsupported = errors.New("login method not supported by provider")
)

// HTTPError is an unexpected non-2xx response from a provider endpoint.
type HTTPError struct {
	Op      string // which step failed, e.g. "anthropic token exchange"
	Status  int    // HTTP status code
	Code    string // OAuth error code from the body, if any
	Message string // OAuth error description or a short excerpt of the body
}

func (e *HTTPError) Error() string {
	s := fmt.Sprintf("%s: HTTP %d", e.Op, e.Status)
	if e.Code != "" {
		s += " " + e.Code
	}
	if e.Message != "" {
		s += ": " + e.Message
	}
	return s
}
