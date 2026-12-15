package aiauth

import "time"

// Credential is a stored login for one provider.
//
// Field use depends on the provider:
//   - OAuth providers (anthropic, openai-codex) use AccessToken, RefreshToken and ExpiresAt.
//   - muse-code keeps the account token in AccessToken and sends APIKey on requests.
//
// A zero ExpiresAt means the credential never expires on its own.
type Credential struct {
	Provider     string    `json:"provider"`
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	APIKey       string    `json:"api_key,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
	AccountID    string    `json:"account_id,omitempty"`
	Email        string    `json:"email,omitempty"`
	OrgID        string    `json:"org_id,omitempty"`
	OrgName      string    `json:"org_name,omitempty"`
}

// clone returns a copy that can be modified without touching the original.
func (c *Credential) clone() *Credential {
	cp := *c
	return &cp
}

// expiry converts a server-reported lifetime in seconds into a timestamp.
// A non-positive lifetime means "no expiry", so the zero time is returned.
func expiry(now time.Time, seconds int64) time.Time {
	if seconds <= 0 {
		return time.Time{}
	}
	return now.Add(time.Duration(seconds) * time.Second)
}
