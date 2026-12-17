package aiauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	anthropicClientID     = "9d1c250a-e61b-44d9-88ed-5944d1962f5e" // public OAuth client ID
	anthropicAuthorizeURL = "https://claude.ai/oauth/authorize"
	anthropicTokenURL     = "https://api.anthropic.com/v1/oauth/token"
	anthropicRefreshURL   = "https://platform.claude.com/v1/oauth/token"
	anthropicBootstrapURL = "https://api.anthropic.com/api/claude_cli/bootstrap"
	anthropicCallbackPort = 54545
	anthropicCallbackPath = "/callback"
	// AnthropicManualRedirectURL is the redirect Claude Code uses on machines
	// without a reachable localhost: the page shows an authorization code
	// ("code#state") for the user to paste.
	AnthropicManualRedirectURL = "https://platform.claude.com/oauth/code/callback"
	anthropicLoginScopes       = "org:create_api_key user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload"
	anthropicRefreshScopes     = "user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload user:plugins"
	anthropicLongLivedScopes   = "user:inference user:profile"
	anthropicLongLivedSeconds  = 31536000 // one year
	anthropicBootstrapModel    = "claude-opus-4-8"
)

// Anthropic implements the Claude Pro/Max OAuth login (authorization code + PKCE S256).
type Anthropic struct {
	HTTP         *http.Client
	AuthorizeURL string
	TokenURL     string
	RefreshURL   string
	BootstrapURL string
	// CallbackPort is the loopback port registered for this client (54545 by default).
	CallbackPort int
	// ManualRedirectURL, when set, replaces the localhost callback: no listener
	// is started and the user must paste the code through Handler.ManualInput.
	// Use AnthropicManualRedirectURL for servers the user's browser cannot
	// reach on localhost.
	ManualRedirectURL string
	// LongLived requests a one-year token with no refresh token. Such a
	// credential must be replaced by logging in again when it expires.
	LongLived bool
}

// NewAnthropic returns the provider with Anthropic's production endpoints.
func NewAnthropic() *Anthropic {
	return &Anthropic{
		HTTP:         defaultHTTPClient,
		AuthorizeURL: anthropicAuthorizeURL,
		TokenURL:     anthropicTokenURL,
		RefreshURL:   anthropicRefreshURL,
		BootstrapURL: anthropicBootstrapURL,
		CallbackPort: anthropicCallbackPort,
	}
}

func (p *Anthropic) ID() string { return "anthropic" }

type anthropicTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Account      *struct {
		UUID         string `json:"uuid"`
		EmailAddress string `json:"email_address"`
	} `json:"account"`
	Organization *struct {
		UUID string `json:"uuid"`
		Name string `json:"name"`
	} `json:"organization"`
}

// Login runs the browser flow. Its callback is on localhost:CallbackPort,
// or the user pastes the redirect when h.ManualInput is set.
func (p *Anthropic) Login(ctx context.Context, h Handler) (*Credential, error) {
	pk, err := newPKCE()
	if err != nil {
		return nil, err
	}
	state, err := newState()
	if err != nil {
		return nil, err
	}

	var cb *callbackServer
	redirect := p.ManualRedirectURL
	if redirect != "" {
		if h.ManualInput == nil {
			return nil, errors.New("anthropic: manual redirect needs Handler.ManualInput")
		}
	} else {
		redirect = fmt.Sprintf("http://localhost:%d%s", p.CallbackPort, anthropicCallbackPath)
		cb, err = listenCallback([]int{p.CallbackPort}, anthropicCallbackPath, state)
		if err != nil {
			if h.ManualInput == nil {
				return nil, err
			}
			cb = nil // manual paste only
		}
	}
	defer cb.Close()

	scope := anthropicLoginScopes
	if p.LongLived {
		scope = anthropicLongLivedScopes
	}
	q := url.Values{}
	q.Set("code", "true")
	q.Set("client_id", anthropicClientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", redirect)
	q.Set("scope", scope)
	q.Set("code_challenge", pk.Challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	h.auth(p.AuthorizeURL+"?"+q.Encode(),
		"Complete login in your browser. If the browser cannot reach this machine, paste the final redirect URL or authorization code.")

	code, err := waitForCode(ctx, cb, h, state)
	if err != nil {
		return nil, err
	}

	body := map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     anthropicClientID,
		"code":          code,
		"state":         state,
		"redirect_uri":  redirect,
		"code_verifier": pk.Verifier,
	}
	if p.LongLived {
		body["expires_in"] = anthropicLongLivedSeconds
	}
	r, err := postJSON(ctx, p.HTTP, p.TokenURL, body, map[string]string{"Accept": "application/json"})
	if err != nil {
		return nil, err
	}
	if !r.ok() {
		return nil, oauthError("anthropic token exchange", r)
	}
	var tok anthropicTokenResponse
	if err := json.Unmarshal(r.Body, &tok); err != nil {
		return nil, fmt.Errorf("anthropic token exchange: invalid JSON: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, errors.New("anthropic token exchange: response has no access_token")
	}

	c := &Credential{
		Provider:     p.ID(),
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		ExpiresAt:    expiry(time.Now(), tok.ExpiresIn),
	}
	if p.LongLived {
		c.RefreshToken = ""
	}
	if tok.Account != nil {
		c.AccountID, c.Email = tok.Account.UUID, tok.Account.EmailAddress
	}
	if tok.Organization != nil {
		c.OrgID, c.OrgName = tok.Organization.UUID, tok.Organization.Name
	}
	// Identity is optional. Fill any gaps from the bootstrap endpoint and ignore its errors.
	if c.AccountID == "" || c.Email == "" || c.OrgID == "" {
		if id, err := p.fetchIdentity(ctx, c.AccessToken); err == nil {
			fill(&c.AccountID, id.AccountID)
			fill(&c.Email, id.Email)
			fill(&c.OrgID, id.OrgID)
			fill(&c.OrgName, id.OrgName)
		}
	}
	return c, nil
}

// Refresh renews the access token with the refresh token. Expired long-lived
// credentials return an error wrapping ErrReloginRequired.
func (p *Anthropic) Refresh(ctx context.Context, c *Credential) (*Credential, error) {
	if c.RefreshToken == "" {
		return nil, fmt.Errorf("anthropic: %w: token has no refresh token", ErrReloginRequired)
	}
	body := map[string]any{
		"grant_type":    "refresh_token",
		"refresh_token": c.RefreshToken,
		"client_id":     anthropicClientID,
		"scope":         anthropicRefreshScopes,
	}
	r, err := postJSON(ctx, p.HTTP, p.RefreshURL, body, map[string]string{"Accept": "application/json"})
	if err != nil {
		return nil, err
	}
	if !r.ok() {
		return nil, oauthError("anthropic refresh", r)
	}
	var tok anthropicTokenResponse
	if err := json.Unmarshal(r.Body, &tok); err != nil {
		return nil, fmt.Errorf("anthropic refresh: invalid JSON: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, errors.New("anthropic refresh: response has no access_token")
	}
	next := c.clone()
	next.AccessToken = tok.AccessToken
	if tok.RefreshToken != "" {
		next.RefreshToken = tok.RefreshToken
	}
	next.ExpiresAt = expiry(time.Now(), tok.ExpiresIn)
	return next, nil
}

func (p *Anthropic) Bearer(c *Credential) string { return c.AccessToken }

type anthropicIdentity struct {
	AccountID, Email, OrgID, OrgName string
}

// fetchIdentity reads account and organization from the Claude CLI bootstrap endpoint.
func (p *Anthropic) fetchIdentity(ctx context.Context, accessToken string) (anthropicIdentity, error) {
	endpoint := p.BootstrapURL + "?entrypoint=cli&model=" + url.QueryEscape(anthropicBootstrapModel)
	r, err := do(ctx, p.HTTP, http.MethodGet, endpoint, "", nil, map[string]string{
		"Accept":         "application/json",
		"Authorization":  "Bearer " + accessToken,
		"anthropic-beta": "oauth-2025-04-20",
	})
	if err != nil {
		return anthropicIdentity{}, err
	}
	if !r.ok() {
		return anthropicIdentity{}, &HTTPError{Op: "anthropic bootstrap", Status: r.Status}
	}
	var data struct {
		OAuthAccount *struct {
			AccountUUID      string `json:"account_uuid"`
			AccountEmail     string `json:"account_email"`
			OrganizationUUID string `json:"organization_uuid"`
			OrganizationName string `json:"organization_name"`
		} `json:"oauth_account"`
	}
	if err := json.Unmarshal(r.Body, &data); err != nil {
		return anthropicIdentity{}, err
	}
	if data.OAuthAccount == nil {
		return anthropicIdentity{}, nil
	}
	a := data.OAuthAccount
	return anthropicIdentity{
		AccountID: a.AccountUUID,
		Email:     a.AccountEmail,
		OrgID:     a.OrganizationUUID,
		OrgName:   a.OrganizationName,
	}, nil
}

// fill sets *dst to v only when *dst is empty and v is not.
func fill(dst *string, v string) {
	if *dst == "" && strings.TrimSpace(v) != "" {
		*dst = v
	}
}
