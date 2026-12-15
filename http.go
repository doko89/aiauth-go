package aiauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxResponseBytes = 1 << 20

var defaultHTTPClient = &http.Client{Timeout: 30 * time.Second}

type response struct {
	Status int
	Body   []byte
}

func (r response) ok() bool { return r.Status >= 200 && r.Status < 300 }

func do(ctx context.Context, client *http.Client, method, endpoint, contentType string, body []byte, headers map[string]string) (response, error) {
	if client == nil {
		client = defaultHTTPClient
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return response{}, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return response{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return response{}, err
	}
	return response{Status: resp.StatusCode, Body: b}, nil
}

func postForm(ctx context.Context, client *http.Client, endpoint string, form url.Values, headers map[string]string) (response, error) {
	return do(ctx, client, http.MethodPost, endpoint, "application/x-www-form-urlencoded", []byte(form.Encode()), headers)
}

func postJSON(ctx context.Context, client *http.Client, endpoint string, payload any, headers map[string]string) (response, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return response{}, err
	}
	return do(ctx, client, http.MethodPost, endpoint, "application/json", b, headers)
}

// oauthError turns a non-2xx OAuth response into an error. An invalid_grant
// response wraps ErrInvalidGrant, except account_on_hold, which the caller can appeal.
func oauthError(op string, r response) error {
	code, desc := describeOAuthError(r.Body)
	if code == "invalid_grant" && desc != "account_on_hold" {
		return fmt.Errorf("%s: %w: %s", op, ErrInvalidGrant, desc)
	}
	return &HTTPError{Op: op, Status: r.Status, Code: code, Message: desc}
}

// describeOAuthError extracts the error code and description from an OAuth
// error body. Non-JSON bodies are returned as a short excerpt in the description.
func describeOAuthError(body []byte) (code, desc string) {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return "", excerpt(string(body))
	}
	code = anyString(m["error"])
	desc = anyString(m["error_description"])
	if desc == "" {
		desc = anyString(m["message"])
	}
	return code, desc
}

func anyString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		c, msg := anyString(x["code"]), anyString(x["message"])
		switch {
		case c != "" && msg != "" && c != msg:
			return c + ": " + msg
		case c != "":
			return c
		default:
			return msg
		}
	default:
		return fmt.Sprint(x)
	}
}

func excerpt(s string) string {
	s = strings.TrimSpace(s)
	const max = 500
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}
