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
	museClientID    = "1031625952748946"
	museDeviceURL   = "https://auth.meta.com/oidc/device/authorization/"
	museTokenURL    = "https://auth.meta.com/oidc/device/token/"
	museKeyURL      = "https://api.meta.ai/muse-code/key"
	museAPIVersion  = "1.0.0"
	museDeviceGrant = "urn:ietf:params:oauth:grant-type:device_code"
)

// MuseCode implements the Meta Muse Code (Subscription) login. It is a device-code
// flow followed by an exchange of the account token for an API key. The
// API key is what inference requests use.
type MuseCode struct {
	HTTP      *http.Client
	DeviceURL string
	TokenURL  string
	KeyURL    string

	sleep sleepFunc // test hook; nil means real time
}

// NewMuseCode returns the provider with Meta's production endpoints.
func NewMuseCode() *MuseCode {
	return &MuseCode{
		HTTP:      defaultHTTPClient,
		DeviceURL: museDeviceURL,
		TokenURL:  museTokenURL,
		KeyURL:    museKeyURL,
	}
}

func (p *MuseCode) ID() string { return "muse-code" }

// Login runs the device-code flow, then mints the subscription API key.
func (p *MuseCode) Login(ctx context.Context, h Handler) (*Credential, error) {
	r, err := postForm(ctx, p.HTTP, p.DeviceURL, url.Values{"client_id": {museClientID}}, museHeaders())
	if err != nil {
		return nil, err
	}
	if !r.ok() {
		_, desc := describeOAuthError(r.Body)
		return nil, &HTTPError{Op: "muse-code device authorization", Status: r.Status, Message: desc}
	}
	var dev struct {
		DeviceCode              string  `json:"device_code"`
		UserCode                string  `json:"user_code"`
		VerificationURI         string  `json:"verification_uri"`
		VerificationURIComplete string  `json:"verification_uri_complete"`
		Interval                flexInt `json:"interval"`
		ExpiresIn               int64   `json:"expires_in"`
	}
	if err := json.Unmarshal(r.Body, &dev); err != nil {
		return nil, fmt.Errorf("muse-code device authorization: invalid JSON: %w", err)
	}
	if dev.DeviceCode == "" || dev.UserCode == "" {
		return nil, errors.New("muse-code device authorization: response is missing device_code or user_code")
	}

	verifyURL := dev.VerificationURIComplete
	if verifyURL == "" {
		verifyURL = dev.VerificationURI
	}
	h.auth(verifyURL, "Enter code: "+dev.UserCode)

	interval := time.Duration(dev.Interval) * time.Second
	expires := time.Duration(dev.ExpiresIn) * time.Second

	var accessToken string
	err = pollDevice(ctx, interval, expires, p.sleep, func(ctx context.Context) (pollOutcome, error) {
		tr, err := postForm(ctx, p.HTTP, p.TokenURL, url.Values{
			"grant_type":  {museDeviceGrant},
			"device_code": {dev.DeviceCode},
			"client_id":   {museClientID},
		}, museHeaders())
		if err != nil {
			return pollPending, err
		}
		if tr.ok() {
			var tok struct {
				AccessToken string `json:"access_token"`
			}
			if err := json.Unmarshal(tr.Body, &tok); err != nil || tok.AccessToken == "" {
				return pollPending, errors.New("muse-code token response is missing access_token")
			}
			accessToken = tok.AccessToken
			return pollDone, nil
		}
		code, desc := describeOAuthError(tr.Body)
		switch code {
		case "authorization_pending":
			return pollPending, nil
		case "slow_down":
			return pollSlowDown, nil
		case "expired_token":
			return pollPending, fmt.Errorf("muse-code device flow: %w: %s", ErrDeviceTimeout, desc)
		case "access_denied":
			return pollPending, fmt.Errorf("muse-code device flow: %w: access_denied %s", ErrLoginCancelled, desc)
		default:
			return pollPending, &HTTPError{Op: "muse-code token polling", Status: tr.Status, Code: code, Message: desc}
		}
	})
	if err != nil {
		return nil, err
	}

	h.progress("Minting Muse Code API key…")
	return p.mintKey(ctx, accessToken)
}

// Refresh is not supported. Muse Code tokens do not expire and cannot be
// refreshed, so an unusable credential requires logging in again.
func (p *MuseCode) Refresh(ctx context.Context, c *Credential) (*Credential, error) {
	return nil, fmt.Errorf("muse-code: %w: refresh is not supported", ErrReloginRequired)
}

// Bearer returns the API key. The account token is only used to mint keys.
func (p *MuseCode) Bearer(c *Credential) string { return c.APIKey }

type museKeyResponse struct {
	APIKey                  string `json:"api_key"`
	ActionURL               string `json:"action_url"`
	RequirePaymentActionURL string `json:"require_payment_action_url"`
	RequirePayment          bool   `json:"require_payment"`
	UserEmail               string `json:"user_email"`
	UserID                  string `json:"user_id"`
	IsSubsActive            *bool  `json:"is_subs_active"`
}

// mintKey exchanges the account token for the subscription API key.
func (p *MuseCode) mintKey(ctx context.Context, accessToken string) (*Credential, error) {
	headers := museHeaders()
	headers["Authorization"] = "Bearer " + accessToken
	r, err := postJSON(ctx, p.HTTP, p.KeyURL, map[string]bool{"onboard": true}, headers)
	if err != nil {
		return nil, err
	}
	if !r.ok() {
		_, desc := describeOAuthError(r.Body)
		return nil, &HTTPError{Op: "muse-code key exchange", Status: r.Status, Message: desc}
	}
	var k museKeyResponse
	if err := json.Unmarshal(r.Body, &k); err != nil {
		return nil, fmt.Errorf("muse-code key exchange: invalid JSON: %w", err)
	}
	if k.IsSubsActive != nil && !*k.IsSubsActive {
		return nil, ErrSubscriptionInactive
	}
	apiKey := strings.TrimSpace(k.APIKey)
	if apiKey == "" {
		action := firstNonEmpty(strings.TrimSpace(k.ActionURL), strings.TrimSpace(k.RequirePaymentActionURL))
		if k.RequirePayment || action != "" {
			if action != "" {
				return nil, fmt.Errorf("%w: open %s", ErrSubscriptionRequired, action)
			}
			return nil, ErrSubscriptionRequired
		}
		return nil, errors.New("muse-code key exchange: response is missing api_key")
	}
	email := strings.ToLower(strings.TrimSpace(k.UserEmail))
	accountID := firstNonEmpty(strings.TrimSpace(k.UserID), email)
	if accountID == "" {
		return nil, errors.New("muse-code key exchange: response is missing a stable account identity")
	}
	return &Credential{
		Provider:    p.ID(),
		AccessToken: accessToken,
		APIKey:      apiKey,
		AccountID:   accountID,
		Email:       email,
	}, nil
}

func museHeaders() map[string]string {
	return map[string]string{
		"Accept":        "application/json",
		"x-api-version": museAPIVersion,
	}
}
