package aiauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// noSleep makes device polling instant in tests.
func noSleep(ctx context.Context, d time.Duration) error { return ctx.Err() }

func writeJSON(t *testing.T, w http.ResponseWriter, status int, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Fatal(err)
	}
}

func TestPKCE_RFC7636Vector(t *testing.T) {
	// Appendix B of RFC 7636.
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const want = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := challengeS256(verifier); got != want {
		t.Fatalf("challenge = %s, want %s", got, want)
	}
	pk, err := newPKCE()
	if err != nil {
		t.Fatal(err)
	}
	if len(pk.Verifier) < 43 || pk.Verifier == pk.Challenge || challengeS256(pk.Verifier) != pk.Challenge {
		t.Fatalf("bad generated pair: %+v", pk)
	}
}

func TestParseManualInput(t *testing.T) {
	cases := []struct {
		in, code, state string
		wantErr         bool
	}{
		{in: "abc", code: "abc"},
		{in: "abc#st", code: "abc", state: "st"},
		{in: "code=abc&state=st", code: "abc", state: "st"},
		{in: "http://localhost:54545/callback?code=abc&state=st", code: "abc", state: "st"},
		{in: "  ", wantErr: true},
		{in: "http://localhost/callback?state=st", wantErr: true},
	}
	for _, c := range cases {
		code, state, err := parseManualInput(c.in)
		if (err != nil) != c.wantErr {
			t.Fatalf("%q: err = %v, wantErr %v", c.in, err, c.wantErr)
		}
		if code != c.code || state != c.state {
			t.Fatalf("%q: got (%q,%q), want (%q,%q)", c.in, code, state, c.code, c.state)
		}
	}
}

func TestCallbackServer_ReceivesCodeAndRejectsBadState(t *testing.T) {
	cs, err := listenCallback([]int{0}, "/cb", "good")
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	base := "http://127.0.0.1:" + strconv.Itoa(cs.port) + "/cb"
	resp, err := http.Get(base + "?code=x&state=bad")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad state: status %d, want 400", resp.StatusCode)
	}

	resp, err = http.Get(base + "?code=the-code&state=good")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("good state: status %d", resp.StatusCode)
	}

	select {
	case r := <-cs.ch:
		if r.err != nil || r.code != "the-code" {
			t.Fatalf("got %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no callback delivered")
	}
}

func TestPollDevice_SlowDownAndPending(t *testing.T) {
	var waits []time.Duration
	sleep := func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	outcomes := []pollOutcome{pollPending, pollSlowDown, pollPending, pollDone}
	i := 0
	err := pollDevice(context.Background(), 2*time.Second, time.Minute, sleep, func(context.Context) (pollOutcome, error) {
		o := outcomes[i]
		i++
		return o, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// pending -> wait 2s; slow_down -> interval becomes 7s, wait 7s; pending -> wait 7s; done.
	want := []time.Duration{2 * time.Second, 7 * time.Second, 7 * time.Second}
	if len(waits) != len(want) {
		t.Fatalf("waits = %v, want %v", waits, want)
	}
	for k := range want {
		if waits[k] != want[k] {
			t.Fatalf("waits = %v, want %v", waits, want)
		}
	}
}

func TestPollDevice_Expires(t *testing.T) {
	err := pollDevice(context.Background(), time.Second, 20*time.Millisecond, noSleep, func(context.Context) (pollOutcome, error) {
		return pollPending, nil
	})
	if !errors.Is(err, ErrDeviceTimeout) {
		t.Fatalf("err = %v, want ErrDeviceTimeout", err)
	}
}

func TestFileStore_RoundTripAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "auth.json")
	s := NewFileStore(path)
	c := &Credential{Provider: "anthropic", AccessToken: "a", RefreshToken: "r", ExpiresAt: time.Now().Add(time.Hour).Round(time.Second)}
	if err := s.Put(c); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get("anthropic")
	if err != nil || got == nil || got.AccessToken != "a" || got.RefreshToken != "r" {
		t.Fatalf("get = %+v, %v", got, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("mode = %o, want 600", mode)
	}
	if err := s.Delete("anthropic"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get("anthropic"); got != nil {
		t.Fatal("credential still present after delete")
	}
	if none, err := s.Get("nope"); none != nil || err != nil {
		t.Fatalf("missing provider: %v %v", none, err)
	}
}

func TestAnthropic_RefreshKeepsRefreshTokenWhenOmitted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["grant_type"] != "refresh_token" || body["refresh_token"] != "old-r" {
			writeJSON(t, w, 400, map[string]string{"error": "bad_request"})
			return
		}
		writeJSON(t, w, 200, map[string]any{"access_token": "new-a", "expires_in": 3600})
	}))
	defer srv.Close()

	p := NewAnthropic()
	p.HTTP = srv.Client()
	p.RefreshURL = srv.URL
	next, err := p.Refresh(context.Background(), &Credential{Provider: "anthropic", AccessToken: "old-a", RefreshToken: "old-r"})
	if err != nil {
		t.Fatal(err)
	}
	if next.AccessToken != "new-a" || next.RefreshToken != "old-r" || next.ExpiresAt.IsZero() {
		t.Fatalf("next = %+v", next)
	}
}

func TestAnthropic_InvalidGrantAndAccountOnHold(t *testing.T) {
	descs := map[string]string{"dead": "token revoked", "held": "account_on_hold"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		writeJSON(t, w, 400, map[string]string{"error": "invalid_grant", "error_description": descs[body["refresh_token"]]})
	}))
	defer srv.Close()

	p := NewAnthropic()
	p.HTTP = srv.Client()
	p.RefreshURL = srv.URL

	_, err := p.Refresh(context.Background(), &Credential{RefreshToken: "dead"})
	if !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("dead: err = %v, want ErrInvalidGrant", err)
	}
	_, err = p.Refresh(context.Background(), &Credential{RefreshToken: "held"})
	if errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("account_on_hold must not be treated as a dead grant: %v", err)
	}
}

func TestAnthropic_LongLivedHasNoRefresh(t *testing.T) {
	p := NewAnthropic()
	_, err := p.Refresh(context.Background(), &Credential{AccessToken: "x"})
	if !errors.Is(err, ErrReloginRequired) {
		t.Fatalf("err = %v, want ErrReloginRequired", err)
	}
}

func jwt(payload map[string]any) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	b, _ := json.Marshal(payload)
	return h + "." + base64.RawURLEncoding.EncodeToString(b) + ".sig"
}

func TestCodex_DeviceFlowEndToEnd(t *testing.T) {
	access := jwt(map[string]any{
		"https://api.openai.com/auth":    map[string]any{"chatgpt_account_id": "acct-1"},
		"https://api.openai.com/profile": map[string]any{"email": "Dev@Example.com"},
	})
	polls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/usercode"):
			writeJSON(t, w, 200, map[string]any{"device_auth_id": "dev-1", "user_code": "ABCD", "interval": "1"})
		case strings.HasSuffix(r.URL.Path, "/deviceauth/token"):
			polls++
			if polls == 1 {
				w.WriteHeader(http.StatusForbidden) // still pending
				return
			}
			writeJSON(t, w, 200, map[string]any{"authorization_code": "ac", "code_verifier": "cv"})
		case r.URL.Path == "/oauth/token":
			_ = r.ParseForm()
			if r.Form.Get("code") != "ac" || r.Form.Get("code_verifier") != "cv" {
				writeJSON(t, w, 400, map[string]string{"error": "bad"})
				return
			}
			writeJSON(t, w, 200, map[string]any{"access_token": access, "refresh_token": "rt", "expires_in": 3600})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := NewCodex()
	p.HTTP = srv.Client()
	p.DeviceUserCodeURL = srv.URL + "/usercode"
	p.DeviceTokenURL = srv.URL + "/deviceauth/token"
	p.TokenURL = srv.URL + "/oauth/token"
	p.sleep = noSleep

	var gotInstr string
	h := Handler{OnAuth: func(_, instr string) { gotInstr = instr }}
	c, err := p.LoginDevice(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	if gotInstr != "Enter code: ABCD" {
		t.Fatalf("instructions = %q", gotInstr)
	}
	if c.AccountID != "acct-1" || c.OrgID != "acct-1" || c.Email != "dev@example.com" || c.RefreshToken != "rt" {
		t.Fatalf("credential = %+v", c)
	}
}

func TestCodex_RefreshKeepsOrgFields(t *testing.T) {
	access := jwt(map[string]any{"https://api.openai.com/profile": map[string]any{"email": "new@example.com"}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, 200, map[string]any{"access_token": access, "expires_in": 60})
	}))
	defer srv.Close()

	p := NewCodex()
	p.HTTP = srv.Client()
	p.TokenURL = srv.URL
	prev := &Credential{Provider: "openai-codex", AccessToken: "old", RefreshToken: "r", OrgID: "org-9", OrgName: "plus", AccountID: "acct-9"}
	next, err := p.Refresh(context.Background(), prev)
	if err != nil {
		t.Fatal(err)
	}
	if next.OrgID != "org-9" || next.OrgName != "plus" || next.AccountID != "acct-9" || next.Email != "new@example.com" || next.RefreshToken != "r" {
		t.Fatalf("next = %+v", next)
	}
}

func TestMuseCode_DeviceFlowAndKeyMint(t *testing.T) {
	polls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/device":
			writeJSON(t, w, 200, map[string]any{
				"device_code": "dc", "user_code": "WXYZ", "verification_uri": "https://v", "interval": 1, "expires_in": 600,
			})
		case "/token":
			polls++
			if polls == 1 {
				writeJSON(t, w, 400, map[string]string{"error": "authorization_pending"})
				return
			}
			writeJSON(t, w, 200, map[string]string{"access_token": "acc"})
		case "/key":
			if r.Header.Get("Authorization") != "Bearer acc" {
				writeJSON(t, w, 401, map[string]string{"error": "unauthorized"})
				return
			}
			writeJSON(t, w, 200, map[string]any{"api_key": "mk", "user_email": "U@X.com", "user_id": "u1", "is_subs_active": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := NewMuseCode()
	p.HTTP = srv.Client()
	p.DeviceURL = srv.URL + "/device"
	p.TokenURL = srv.URL + "/token"
	p.KeyURL = srv.URL + "/key"
	p.sleep = noSleep

	var instr string
	c, err := p.Login(context.Background(), Handler{OnAuth: func(_, i string) { instr = i }})
	if err != nil {
		t.Fatal(err)
	}
	if instr != "Enter code: WXYZ" {
		t.Fatalf("instr = %q", instr)
	}
	if c.APIKey != "mk" || c.AccessToken != "acc" || c.AccountID != "u1" || c.Email != "u@x.com" {
		t.Fatalf("credential = %+v", c)
	}
	if p.Bearer(c) != "mk" {
		t.Fatal("muse bearer must be the API key")
	}
}

func TestMuseCode_InactiveSubscription(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, 200, map[string]any{"is_subs_active": false})
	}))
	defer srv.Close()
	p := NewMuseCode()
	p.HTTP = srv.Client()
	p.KeyURL = srv.URL
	_, err := p.mintKey(context.Background(), "acc")
	if !errors.Is(err, ErrSubscriptionInactive) {
		t.Fatalf("err = %v", err)
	}
}

type fakeProvider struct {
	id        string
	refreshes int
	err       error
}

func (f *fakeProvider) ID() string { return f.id }
func (f *fakeProvider) Login(context.Context, Handler) (*Credential, error) {
	return &Credential{AccessToken: "login-token"}, nil
}
func (f *fakeProvider) Refresh(_ context.Context, c *Credential) (*Credential, error) {
	f.refreshes++
	if f.err != nil {
		return nil, f.err
	}
	n := c.clone()
	n.AccessToken = "refreshed"
	n.ExpiresAt = time.Now().Add(time.Hour)
	return n, nil
}
func (f *fakeProvider) Bearer(c *Credential) string { return c.AccessToken }

func TestManager_TokenRefreshesNearExpiry(t *testing.T) {
	store := NewMemoryStore()
	fp := &fakeProvider{id: "fake"}
	m := NewManager(store, WithProvider(fp), WithEnvLookup(func(string) string { return "" }))
	_ = store.Put(&Credential{Provider: "fake", AccessToken: "old", RefreshToken: "r", ExpiresAt: time.Now().Add(time.Minute)})

	tok, err := m.Token(context.Background(), "fake")
	if err != nil || tok != "refreshed" || fp.refreshes != 1 {
		t.Fatalf("tok=%q err=%v refreshes=%d", tok, err, fp.refreshes)
	}
	// A second call must not refresh again.
	if tok, _ := m.Token(context.Background(), "fake"); tok != "refreshed" || fp.refreshes != 1 {
		t.Fatalf("second call: tok=%q refreshes=%d", tok, fp.refreshes)
	}
	if stored, _ := store.Get("fake"); stored.AccessToken != "refreshed" {
		t.Fatal("refreshed credential was not stored")
	}
}

func TestManager_InvalidGrantNeedsRelogin(t *testing.T) {
	store := NewMemoryStore()
	fp := &fakeProvider{id: "fake", err: ErrInvalidGrant}
	m := NewManager(store, WithProvider(fp), WithEnvLookup(func(string) string { return "" }))
	_ = store.Put(&Credential{Provider: "fake", AccessToken: "old", RefreshToken: "r", ExpiresAt: time.Now().Add(time.Second)})

	_, err := m.Token(context.Background(), "fake")
	if !errors.Is(err, ErrReloginRequired) {
		t.Fatalf("err = %v, want ErrReloginRequired", err)
	}
	if stored, _ := store.Get("fake"); stored == nil {
		t.Fatal("credential should be kept until the user logs in again")
	}
}

func TestManager_EnvFallbackAndNotLoggedIn(t *testing.T) {
	env := map[string]string{"ANTHROPIC_API_KEY": "sk-env"}
	m := NewManager(NewMemoryStore(), WithEnvLookup(func(k string) string { return env[k] }))

	tok, err := m.Token(context.Background(), "anthropic")
	if err != nil || tok != "sk-env" {
		t.Fatalf("tok=%q err=%v", tok, err)
	}
	_, err = m.Token(context.Background(), "openai-codex")
	if !errors.Is(err, ErrNotLoggedIn) {
		t.Fatalf("err = %v, want ErrNotLoggedIn", err)
	}
	_, err = m.Token(context.Background(), "nope")
	if !errors.Is(err, ErrUnknownProvider) {
		t.Fatalf("err = %v, want ErrUnknownProvider", err)
	}
}

func TestManager_LoginDeviceUnsupported(t *testing.T) {
	m := NewManager(nil)
	_, err := m.LoginDevice(context.Background(), "anthropic", Handler{})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("err = %v, want ErrUnsupported", err)
	}
}

func TestManager_ConcurrentTokenCallsRefreshOnce(t *testing.T) {
	store := NewMemoryStore()
	fp := &fakeProvider{id: "fake"}
	m := NewManager(store, WithProvider(fp), WithEnvLookup(func(string) string { return "" }))
	_ = store.Put(&Credential{Provider: "fake", AccessToken: "old", RefreshToken: "r", ExpiresAt: time.Now()})

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := m.Token(context.Background(), "fake"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if fp.refreshes != 1 {
		t.Fatalf("refreshes = %d, want 1", fp.refreshes)
	}
}

func TestManager_TransientRefreshFailureKeepsValidToken(t *testing.T) {
	store := NewMemoryStore()
	fp := &fakeProvider{id: "fake", err: errors.New("network down")}
	m := NewManager(store, WithProvider(fp), WithEnvLookup(func(string) string { return "" }))
	_ = store.Put(&Credential{Provider: "fake", AccessToken: "still-good", RefreshToken: "r", ExpiresAt: time.Now().Add(time.Minute)})

	tok, err := m.Token(context.Background(), "fake")
	if err != nil || tok != "still-good" {
		t.Fatalf("tok=%q err=%v, want still-good", tok, err)
	}
}

func TestManager_ExpiredAndUnrefreshableFallsBackToEnv(t *testing.T) {
	store := NewMemoryStore()
	fp := &fakeProvider{id: "fake", err: ErrReloginRequired}
	m := NewManager(store, WithProvider(fp), WithEnvTokens("fake", "FAKE_TOKEN"),
		WithEnvLookup(func(k string) string {
			if k == "FAKE_TOKEN" {
				return "env-token"
			}
			return ""
		}))
	_ = store.Put(&Credential{Provider: "fake", AccessToken: "old", ExpiresAt: time.Now().Add(-time.Hour)})

	tok, err := m.Token(context.Background(), "fake")
	if err != nil || tok != "env-token" {
		t.Fatalf("tok=%q err=%v, want env-token", tok, err)
	}
	// Without env, the refresh error is reported, not ErrNotLoggedIn.
	m2 := NewManager(store, WithProvider(fp), WithEnvLookup(func(string) string { return "" }))
	if _, err := m2.Token(context.Background(), "fake"); !errors.Is(err, ErrReloginRequired) {
		t.Fatalf("err = %v, want ErrReloginRequired", err)
	}
}

// rotatingProvider simulates another process having rotated the refresh token
// while this one was refreshing with the old one.
type rotatingProvider struct {
	fakeProvider
	store Store
}

func (r *rotatingProvider) Refresh(ctx context.Context, c *Credential) (*Credential, error) {
	_ = r.store.Put(&Credential{Provider: r.id, AccessToken: "rotated", RefreshToken: "r2", ExpiresAt: time.Now().Add(time.Hour)})
	return nil, ErrInvalidGrant
}

func TestManager_InvalidGrantPicksUpRotatedCredential(t *testing.T) {
	store := NewMemoryStore()
	rp := &rotatingProvider{fakeProvider: fakeProvider{id: "fake"}, store: store}
	m := NewManager(store, WithProvider(rp), WithEnvLookup(func(string) string { return "" }))
	_ = store.Put(&Credential{Provider: "fake", AccessToken: "old", RefreshToken: "r1", ExpiresAt: time.Now().Add(time.Second)})

	tok, err := m.Token(context.Background(), "fake")
	if err != nil || tok != "rotated" {
		t.Fatalf("tok=%q err=%v, want rotated", tok, err)
	}
}

func TestFileStore_DeleteAndCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.json")
	s := NewFileStore(path)
	_ = s.Put(&Credential{Provider: "a", AccessToken: "x"})
	_ = s.Put(&Credential{Provider: "b", AccessToken: "y"})
	if err := s.Delete("a"); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.Get("a"); c != nil {
		t.Fatal("a should be deleted")
	}
	if c, _ := s.Get("b"); c == nil || c.AccessToken != "y" {
		t.Fatal("b should remain")
	}
	if err := s.Delete("missing"); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(path, []byte("{not json"), 0o600)
	if _, err := s.Get("b"); err == nil {
		t.Fatal("expected parse error for corrupt file")
	}
}

func TestMuseCode_DeviceErrorsMapToSentinels(t *testing.T) {
	for code, want := range map[string]error{"expired_token": ErrDeviceTimeout, "access_denied": ErrLoginCancelled} {
		code, want := code, want
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "authorization") {
				writeJSON(t, w, 200, map[string]any{"device_code": "d", "user_code": "u", "verification_uri": "https://x", "interval": 1, "expires_in": 60})
				return
			}
			writeJSON(t, w, 400, map[string]any{"error": code})
		}))
		p := NewMuseCode()
		p.DeviceURL, p.TokenURL, p.sleep = srv.URL+"/authorization/", srv.URL+"/token/", noSleep
		_, err := p.Login(context.Background(), Handler{})
		srv.Close()
		if !errors.Is(err, want) {
			t.Fatalf("%s: err = %v, want %v", code, err, want)
		}
	}
}

func TestWaitForCode_ManualInputAndStateMismatch(t *testing.T) {
	h := Handler{ManualInput: func(ctx context.Context) (string, error) { return "thecode#st", nil }}
	code, err := waitForCode(context.Background(), nil, h, "st")
	if err != nil || code != "thecode" {
		t.Fatalf("code=%q err=%v", code, err)
	}
	if _, err := waitForCode(context.Background(), nil, h, "other"); err == nil {
		t.Fatal("expected state mismatch error")
	}
}

func TestAnthropic_BrowserLoginViaManualInputFillsIdentity(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["code"] != "abc" || body["code_verifier"] == "" {
			writeJSON(t, w, 400, map[string]any{"error": "invalid_request"})
			return
		}
		writeJSON(t, w, 200, map[string]any{"access_token": "at", "refresh_token": "rt", "expires_in": 3600})
	})
	mux.HandleFunc("/boot", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, 200, map[string]any{"oauth_account": map[string]any{
			"account_uuid": "acc", "account_email": "a@b.c", "organization_uuid": "org", "organization_name": "Org"}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := NewAnthropic()
	p.TokenURL, p.BootstrapURL = srv.URL+"/token", srv.URL+"/boot"
	p.CallbackPort = 0 // any free port
	c, err := p.Login(context.Background(), Handler{
		OnAuth:      func(string, string) {},
		ManualInput: func(context.Context) (string, error) { return "abc", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.AccessToken != "at" || c.RefreshToken != "rt" || c.AccountID != "acc" || c.Email != "a@b.c" || c.OrgID != "org" {
		t.Fatalf("credential = %+v", c)
	}
}

func TestAnthropic_ManualRedirectSkipsListenerAndUsesPastedCode(t *testing.T) {
	var gotRedirect, gotCode string
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotRedirect, _ = body["redirect_uri"].(string)
		gotCode, _ = body["code"].(string)
		writeJSON(t, w, 200, map[string]any{
			"access_token": "at", "refresh_token": "rt", "expires_in": 3600,
			"account": map[string]any{"uuid": "a", "email_address": "a@b.c"}, "organization": map[string]any{"uuid": "o", "name": "O"}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := NewAnthropic()
	p.TokenURL = srv.URL + "/token"
	p.ManualRedirectURL = AnthropicManualRedirectURL
	var authURL string
	c, err := p.Login(context.Background(), Handler{
		OnAuth: func(u, _ string) { authURL = u },
		ManualInput: func(context.Context) (string, error) {
			u, _ := url.Parse(authURL)
			return "pasted#" + u.Query().Get("state"), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	if u.Query().Get("redirect_uri") != AnthropicManualRedirectURL || gotRedirect != AnthropicManualRedirectURL {
		t.Fatalf("redirect: authorize=%q token=%q", u.Query().Get("redirect_uri"), gotRedirect)
	}
	if gotCode != "pasted" || c.AccessToken != "at" {
		t.Fatalf("code=%q cred=%+v", gotCode, c)
	}
}

func TestAnthropic_ManualRedirectRequiresManualInput(t *testing.T) {
	p := NewAnthropic()
	p.ManualRedirectURL = AnthropicManualRedirectURL
	if _, err := p.Login(context.Background(), Handler{}); err == nil {
		t.Fatal("expected error without ManualInput")
	}
}
