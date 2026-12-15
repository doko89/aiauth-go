package aiauth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// callbackServer listens on 127.0.0.1 (and [::1] when available) for the OAuth redirect of a browser login.
type callbackServer struct {
	ln   net.Listener
	srv  *http.Server
	port int
	ch   chan callbackResult
	once sync.Once
}

type callbackResult struct {
	code string
	err  error
}

type manualResult struct {
	value string
	err   error
}

// listenCallback binds the first free port in ports and serves path. Requests
// whose state does not match are rejected and the server keeps waiting.
func listenCallback(ports []int, path, state string) (*callbackServer, error) {
	var lastErr error = errors.New("no ports configured")
	for _, port := range ports {
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			lastErr = err
			continue
		}
		cs := &callbackServer{
			ln:   ln,
			port: ln.Addr().(*net.TCPAddr).Port,
			ch:   make(chan callbackResult, 1),
		}
		mux := http.NewServeMux()
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			cs.handle(w, r, state)
		})
		cs.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = cs.srv.Serve(ln) }()
		// "localhost" may resolve to ::1, so serve the same port there too (best effort).
		if ln6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(cs.port))); err == nil {
			go func() { _ = cs.srv.Serve(ln6) }()
		}
		return cs, nil
	}
	return nil, fmt.Errorf("%w: %v", ErrCallbackUnavailable, lastErr)
}

func (cs *callbackServer) handle(w http.ResponseWriter, r *http.Request, state string) {
	q := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
		writePage(w, http.StatusBadRequest, "Login failed", "State does not match. Start the login again.")
		return
	}
	if e := q.Get("error"); e != "" {
		cs.deliver(callbackResult{err: fmt.Errorf("authorization failed: %s %s", e, q.Get("error_description"))})
		writePage(w, http.StatusBadRequest, "Login failed", "The provider returned an error: "+e)
		return
	}
	code := q.Get("code")
	if code == "" {
		writePage(w, http.StatusBadRequest, "Login failed", "No authorization code in the callback.")
		return
	}
	cs.deliver(callbackResult{code: code})
	writePage(w, http.StatusOK, "Login complete", "You can close this window and return to the terminal.")
}

func (cs *callbackServer) deliver(r callbackResult) {
	cs.once.Do(func() { cs.ch <- r })
}

// Close stops the server and releases the port. It is safe to call on nil.
func (cs *callbackServer) Close() error {
	if cs == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return cs.srv.Shutdown(ctx)
}

func writePage(w http.ResponseWriter, status int, title, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<!doctype html><title>%s</title><p>%s</p>", html.EscapeString(title), html.EscapeString(msg))
}

// waitForCode waits for the authorization code from the local callback or from
// manual input, whichever arrives first. cs may be nil when only manual input is available.
func waitForCode(ctx context.Context, cs *callbackServer, h Handler, state string) (string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var cbCh <-chan callbackResult
	if cs != nil {
		cbCh = cs.ch
	}
	var manualCh <-chan manualResult
	if h.ManualInput != nil {
		ch := make(chan manualResult, 1)
		manualCh = ch
		go func() {
			v, err := h.ManualInput(ctx)
			ch <- manualResult{value: v, err: err}
		}()
	}
	if cbCh == nil && manualCh == nil {
		return "", errors.New("aiauth: no way to receive the authorization code")
	}

	select {
	case r := <-cbCh:
		if r.err != nil {
			return "", r.err
		}
		return r.code, nil
	case m := <-manualCh:
		if m.err != nil {
			return "", fmt.Errorf("%w: %v", ErrLoginCancelled, m.err)
		}
		code, gotState, err := parseManualInput(m.value)
		if err != nil {
			return "", err
		}
		if gotState != "" && gotState != state {
			return "", errors.New("aiauth: pasted redirect has a different state; start the login again")
		}
		return code, nil
	case <-ctx.Done():
		return "", fmt.Errorf("%w: %v", ErrLoginCancelled, ctx.Err())
	}
}

// parseManualInput accepts a full redirect URL, "code=...&state=...", a
// "code#state" string (the format Anthropic shows), or a bare code.
func parseManualInput(input string) (code, state string, err error) {
	s := strings.TrimSpace(input)
	switch {
	case s == "":
		return "", "", errors.New("aiauth: empty authorization input")
	case strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://"):
		u, perr := url.Parse(s)
		if perr != nil {
			return "", "", fmt.Errorf("aiauth: invalid redirect URL: %w", perr)
		}
		code, state = u.Query().Get("code"), u.Query().Get("state")
	case strings.Contains(s, "=") && !strings.Contains(s, "#"):
		q, perr := url.ParseQuery(s)
		if perr != nil {
			return "", "", fmt.Errorf("aiauth: invalid query input: %w", perr)
		}
		code, state = q.Get("code"), q.Get("state")
	case strings.Contains(s, "#"):
		i := strings.IndexByte(s, '#')
		code, state = s[:i], s[i+1:]
	default:
		code = s
	}
	if code == "" {
		return "", "", errors.New("aiauth: no authorization code in input")
	}
	return code, state, nil
}
