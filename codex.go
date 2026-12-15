package aiauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	codexClientID          = "app_EMoamEEZ73f0CkXaXp7hrann"
	codexAuthorizeURL      = "https://auth.openai.com/oauth/authorize"
	codexTokenURL          = "https://auth.openai.com/oauth/token"
	codexScope             = "openid profile email offline_access api.connectors.read api.connectors.invoke"
	codexDeviceUserCodeURL = "https://auth.openai.com/api/accounts/deviceauth/usercode"
	codexDeviceTokenURL    = "https://auth.openai.com/api/accounts/deviceauth/token"
	codexDeviceRedirectURI = "https://auth.openai.com/deviceauth/callback"
	codexDeviceAuthURL     = "https://auth.openai.com/codex/device"
	codexCallbackPath      = "/auth/callback"
	codexDefaultOriginator = "aiauth-go"
	codexClaimAuth         = "https://api.openai.com/auth"
	codexClaimProfile      = "https://api.openai.com/profile"
	codexDevicePollMargin  = 3 * time.Second
	codexDefaultInterval   = 5 * time.Second
)

// Codex implements the ChatGPT Plus/Pro login. Login uses the browser flow.
// LoginDevice uses the headless device-code flow.
type Codex struct {
	HTTP              *http.Client
	AuthorizeURL      string
	TokenURL          string
	DeviceUserCodeURL string
	DeviceTokenURL    string
	DeviceRedirectURI string
	DeviceAuthURL     string
	// CallbackPorts are tried in order for the browser flow. OpenAI only
	// accepts loopback ports 1455 and 1457 for this client.
	CallbackPorts []int
	// Originator is sent as the "originator" parameter. The default is "aiauth-go".
	Originator string

	sleep sleepFunc // test hook; nil means real time
}

// NewCodex returns the provider with OpenAI's production endpoints.
func NewCodex() *Codex {
	return &Codex{
		HTTP:              defaultHTTPClient,
		AuthorizeURL:      codexAuthorizeURL,
		TokenURL:          codexTokenURL,
		DeviceUserCodeURL: codexDeviceUserCodeURL,
		DeviceTokenURL:    codexDeviceTokenURL,
		DeviceRedirectURI: codexDeviceRedirectURI,
		DeviceAuthURL:     codexDeviceAuthURL,
		CallbackPorts:     []int{1455, 1457},
		Originator:        codexDefaultOriginator,
	}
}

func (p *Codex) ID() string { return "openai-codex" }

type codexTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int64  `json:"expires_in"`
}

// Login runs the browser (PKCE) flow.
func (p *Codex) Login(ctx context.Context, h Handler) (*Credential, error) {
	pk, err := newPKCE()
	if err != nil {
		return nil, err
	}
	state, err := newState()
	if err != nil {
		return nil, err
	}

	cb, err := listenCallback(p.CallbackPorts, codexCallbackPath, state)
	port := 0
	if err != nil {
		if h.ManualInput == nil {
			return nil, err
		}
		if len(p.CallbackPorts) > 0 {
			port = p.CallbackPorts[0]
		}
		cb = nil
	} else {
		port = cb.port
	}
	defer cb.Close()

	redirect := fmt.Sprintf("http://localhost:%d%s", port, codexCallbackPath)
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", codexClientID)
	q.Set("redirect_uri", redirect)
	q.Set("scope", codexScope)
	q.Set("code_challenge", pk.Challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	q.Set("id_token_add_organizations", "true")
	q.Set("codex_cli_simplified_flow", "true")
	q.Set("originator", p.originator())
	h.auth(p.AuthorizeURL+"?"+q.Encode(), "Complete login in your browser.")

	code, err := waitForCode(ctx, cb, h, state)
	if err != nil {
		return nil, err
	}
	return p.exchange(ctx, code, pk.Verifier, redirect, nil)
}

// LoginDevice runs the device-code flow. It needs no local port, so it suits
// headless machines or networks where the browser callback returns 403.
func (p *Codex) LoginDevice(ctx context.Context, h Handler) (*Credential, error) {
	h.progress("Initiating device authorization…")
	r, err := postJSON(ctx, p.HTTP, p.DeviceUserCodeURL, map[string]string{"client_id": codexClientID}, nil)
	if err != nil {
		return nil, err
	}
	if !r.ok() {
		_, desc := describeOAuthError(r.Body)
		return nil, &HTTPError{Op: "openai-codex device authorization", Status: r.Status, Message: desc}
	}
	var init struct {
		DeviceAuthID string  `json:"device_auth_id"`
		UserCode     string  `json:"user_code"`
		Interval     flexInt `json:"interval"`
	}
	if err := json.Unmarshal(r.Body, &init); err != nil {
		return nil, fmt.Errorf("openai-codex device authorization: invalid JSON: %w", err)
	}
	if init.DeviceAuthID == "" || init.UserCode == "" {
		return nil, errors.New("openai-codex device authorization: response is missing device_auth_id or user_code")
	}

	interval := time.Duration(init.Interval) * time.Second
	if interval <= 0 {
		interval = codexDefaultInterval
	}
	interval += codexDevicePollMargin

	h.auth(p.DeviceAuthURL, "Enter code: "+init.UserCode)
	h.progress("Waiting for browser authorization (code: " + init.UserCode + ")…")

	var authCode, verifier string
	err = pollDevice(ctx, interval, 0, p.sleep, func(ctx context.Context) (pollOutcome, error) {
		pr, err := postJSON(ctx, p.HTTP, p.DeviceTokenURL, map[string]string{
			"device_auth_id": init.DeviceAuthID,
			"user_code":      init.UserCode,
		}, nil)
		if err != nil {
			return pollPending, err
		}
		// 403 and 404 mean authorization is still pending.
		if pr.Status == http.StatusForbidden || pr.Status == http.StatusNotFound {
			return pollPending, nil
		}
		if !pr.ok() {
			_, desc := describeOAuthError(pr.Body)
			return pollPending, &HTTPError{Op: "openai-codex device polling", Status: pr.Status, Message: desc}
		}
		var d struct {
			AuthorizationCode string `json:"authorization_code"`
			CodeVerifier      string `json:"code_verifier"`
		}
		if err := json.Unmarshal(pr.Body, &d); err != nil {
			return pollPending, fmt.Errorf("openai-codex device polling: invalid JSON: %w", err)
		}
		if d.AuthorizationCode == "" || d.CodeVerifier == "" {
			return pollPending, errors.New("openai-codex device polling: response is missing authorization_code or code_verifier")
		}
		authCode, verifier = d.AuthorizationCode, d.CodeVerifier
		return pollDone, nil
	})
	if err != nil {
		return nil, err
	}

	h.progress("Exchanging authorization code for tokens…")
	return p.exchange(ctx, authCode, verifier, p.DeviceRedirectURI, nil)
}

// Refresh renews the access token. The stored org fields are kept as they
// were at login.
func (p *Codex) Refresh(ctx context.Context, c *Credential) (*Credential, error) {
	if c.RefreshToken == "" {
		return nil, fmt.Errorf("openai-codex: %w: token has no refresh token", ErrReloginRequired)
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {c.RefreshToken},
		"client_id":     {codexClientID},
	}
	r, err := postForm(ctx, p.HTTP, p.TokenURL, form, nil)
	if err != nil {
		return nil, err
	}
	if !r.ok() {
		return nil, oauthError("openai-codex refresh", r)
	}
	var tok codexTokenResponse
	if err := json.Unmarshal(r.Body, &tok); err != nil {
		return nil, fmt.Errorf("openai-codex refresh: invalid JSON: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, errors.New("openai-codex refresh: response has no access_token")
	}
	return p.credentialFromTokens(tok, c)
}

func (p *Codex) Bearer(c *Credential) string { return c.AccessToken }

func (p *Codex) originator() string {
	if s := strings.TrimSpace(p.Originator); s != "" {
		return s
	}
	return codexDefaultOriginator
}

// exchange trades an authorization code and PKCE verifier for tokens.
func (p *Codex) exchange(ctx context.Context, code, verifier, redirectURI string, prev *Credential) (*Credential, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {codexClientID},
		"code":          {code},
		"code_verifier": {verifier},
		"redirect_uri":  {redirectURI},
	}
	r, err := postForm(ctx, p.HTTP, p.TokenURL, form, nil)
	if err != nil {
		return nil, err
	}
	if !r.ok() {
		return nil, oauthError("openai-codex token exchange", r)
	}
	var tok codexTokenResponse
	if err := json.Unmarshal(r.Body, &tok); err != nil {
		return nil, fmt.Errorf("openai-codex token exchange: invalid JSON: %w", err)
	}
	if tok.AccessToken == "" || tok.RefreshToken == "" {
		return nil, errors.New("openai-codex token exchange: response is missing access_token or refresh_token")
	}
	return p.credentialFromTokens(tok, prev)
}

// credentialFromTokens builds a credential from a token response. On refresh
// (prev != nil) the org fields are kept from prev, as upstream does.
func (p *Codex) credentialFromTokens(tok codexTokenResponse, prev *Credential) (*Credential, error) {
	access := decodeCodexClaims(tok.AccessToken)
	idc := decodeCodexClaims(tok.IDToken)

	accountID := firstNonEmpty(access.Auth.AccountID, idc.Auth.AccountID)
	email := strings.ToLower(firstNonEmpty(access.Profile.Email, idc.Profile.Email))
	plan := strings.ToLower(firstNonEmpty(access.Auth.PlanType, idc.Auth.PlanType))

	if prev == nil && accountID == "" && email == "" {
		return nil, errors.New("openai-codex: failed to extract account identity from token")
	}

	c := &Credential{
		Provider:     p.ID(),
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		ExpiresAt:    expiry(time.Now(), tok.ExpiresIn),
		AccountID:    accountID,
		Email:        email,
	}
	if prev == nil {
		c.OrgID = accountID
		c.OrgName = plan
		return c, nil
	}
	if c.RefreshToken == "" {
		c.RefreshToken = prev.RefreshToken
	}
	c.AccountID = firstNonEmpty(accountID, prev.AccountID)
	c.Email = firstNonEmpty(email, prev.Email)
	c.OrgID = prev.OrgID
	c.OrgName = prev.OrgName
	return c, nil
}

type codexClaims struct {
	Auth struct {
		AccountID string `json:"chatgpt_account_id"`
		PlanType  string `json:"chatgpt_plan_type"`
	} `json:"https://api.openai.com/auth"`
	Profile struct {
		Email string `json:"email"`
	} `json:"https://api.openai.com/profile"`
}

// decodeCodexClaims reads the claims of a JWT without verifying its signature.
// The values are only used to label the account locally. The server verifies the token.
func decodeCodexClaims(token string) codexClaims {
	var c codexClaims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return c
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return c
	}
	_ = json.Unmarshal(b, &c)
	return c
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
