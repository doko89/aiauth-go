package aiauth

import "context"

// Provider implements the login flow and token handling for one provider.
type Provider interface {
	// ID is the provider key used in the Store, e.g. "anthropic".
	ID() string
	// Login runs the provider's default login flow and returns a new credential.
	Login(ctx context.Context, h Handler) (*Credential, error)
	// Refresh renews c and returns the new credential. c is not modified.
	// It returns an error wrapping ErrReloginRequired when renewal is not possible.
	Refresh(ctx context.Context, c *Credential) (*Credential, error)
	// Bearer returns the token sent on inference requests for c.
	Bearer(c *Credential) string
}

// DeviceLoginer is implemented by providers that also offer a device-code
// (headless) login alongside their default flow.
type DeviceLoginer interface {
	LoginDevice(ctx context.Context, h Handler) (*Credential, error)
}

// Handler connects a login flow to the user interface.
// Every field is optional.
type Handler struct {
	// OnAuth receives the URL to open (browser flows), or the verification
	// URL for device flows, along with human-readable instructions such as
	// "Enter code: ABCD-1234".
	OnAuth func(url, instructions string)
	// OnProgress receives status messages.
	OnProgress func(message string)
	// ManualInput is used when the browser cannot reach the local callback
	// (SSH, containers). It should ask the user to paste the final redirect
	// URL or the bare authorization code, and return when ctx is done.
	// Without it, a browser login waits for the callback until ctx is cancelled.
	ManualInput func(ctx context.Context) (string, error)
}

func (h Handler) auth(url, instructions string) {
	if h.OnAuth != nil {
		h.OnAuth(url, instructions)
	}
}

func (h Handler) progress(msg string) {
	if h.OnProgress != nil {
		h.OnProgress(msg)
	}
}
