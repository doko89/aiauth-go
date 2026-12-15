package aiauth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// RefreshWindow is how long before expiry a credential is renewed.
const RefreshWindow = 5 * time.Minute

// Manager stores credentials, runs logins, and returns usable tokens. It is
// safe for concurrent use.
type Manager struct {
	store     Store
	providers map[string]Provider
	order     []string
	lookup    func(string) string
	envTokens map[string][]string
	now       func() time.Time

	locksMu sync.Mutex
	locks   map[string]*sync.Mutex // per-provider lock that serializes token refresh
}

// Option configures a Manager.
type Option func(*Manager)

// WithProvider adds p, or replaces the built-in provider with the same ID.
func WithProvider(p Provider) Option {
	return func(m *Manager) { m.add(p) }
}

// WithEnvLookup replaces os.Getenv, mainly for tests.
func WithEnvLookup(lookup func(string) string) Option {
	return func(m *Manager) { m.lookup = lookup }
}

// WithClock replaces time.Now, mainly for tests.
func WithClock(now func() time.Time) Option {
	return func(m *Manager) { m.now = now }
}

// WithEnvTokens sets the environment variables consulted, in order, when no
// stored credential is usable for a provider.
func WithEnvTokens(provider string, vars ...string) Option {
	return func(m *Manager) { m.envTokens[provider] = vars }
}

// NewManager returns a Manager with the built-in providers (anthropic,
// openai-codex, muse-code). A nil store means an in-memory store.
func NewManager(store Store, opts ...Option) *Manager {
	if store == nil {
		store = NewMemoryStore()
	}
	m := &Manager{
		store:     store,
		providers: map[string]Provider{},
		lookup:    os.Getenv,
		envTokens: map[string][]string{
			"anthropic":    {"ANTHROPIC_OAUTH_TOKEN", "ANTHROPIC_API_KEY"},
			"openai-codex": {"OPENAI_CODEX_OAUTH_TOKEN"},
		},
		now:   time.Now,
		locks: map[string]*sync.Mutex{},
	}
	for _, p := range []Provider{NewAnthropic(), NewCodex(), NewMuseCode()} {
		m.add(p)
	}
	for _, o := range opts {
		o(m)
	}
	return m
}

func (m *Manager) add(p Provider) {
	id := p.ID()
	if _, ok := m.providers[id]; !ok {
		m.order = append(m.order, id)
	}
	m.providers[id] = p
}

// Providers returns the registered provider IDs in registration order.
func (m *Manager) Providers() []string {
	return append([]string(nil), m.order...)
}

func (m *Manager) provider(id string) (Provider, error) {
	p, ok := m.providers[id]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, id)
	}
	return p, nil
}

// Login runs the provider's default flow and stores the result.
func (m *Manager) Login(ctx context.Context, id string, h Handler) (*Credential, error) {
	p, err := m.provider(id)
	if err != nil {
		return nil, err
	}
	c, err := p.Login(ctx, h)
	if err != nil {
		return nil, err
	}
	return m.save(id, c)
}

// LoginDevice runs the device-code flow for providers that offer one and stores the result.
func (m *Manager) LoginDevice(ctx context.Context, id string, h Handler) (*Credential, error) {
	p, err := m.provider(id)
	if err != nil {
		return nil, err
	}
	dl, ok := p.(DeviceLoginer)
	if !ok {
		return nil, fmt.Errorf("%w: %s has no device flow", ErrUnsupported, id)
	}
	c, err := dl.LoginDevice(ctx, h)
	if err != nil {
		return nil, err
	}
	return m.save(id, c)
}

func (m *Manager) save(id string, c *Credential) (*Credential, error) {
	c.Provider = id
	if err := m.store.Put(c); err != nil {
		return nil, err
	}
	return c, nil
}

// Logout deletes the stored credential for id.
func (m *Manager) Logout(id string) error {
	return m.store.Delete(id)
}

// Credential returns the stored credential for id, or (nil, nil) when none is stored.
func (m *Manager) Credential(id string) (*Credential, error) {
	return m.store.Get(id)
}

// lockFor returns the refresh lock of one provider, so a slow refresh for one
// provider does not block the others.
func (m *Manager) lockFor(id string) *sync.Mutex {
	m.locksMu.Lock()
	defer m.locksMu.Unlock()
	l, ok := m.locks[id]
	if !ok {
		l = &sync.Mutex{}
		m.locks[id] = l
	}
	return l
}

// needsRefresh reports whether c expires within RefreshWindow.
func (m *Manager) needsRefresh(c *Credential) bool {
	return !c.ExpiresAt.IsZero() && !m.now().Add(RefreshWindow).Before(c.ExpiresAt)
}

// Token returns a bearer token for id, ready to use on a request.
//
// Resolution order:
//  1. The stored credential. It is refreshed first if it expires within RefreshWindow.
//     If that refresh fails for a transient reason (network error, 5xx) and the
//     stored token has not expired yet, the stored token is returned.
//  2. The environment variables set for the provider, in order. These are also
//     used when the stored credential cannot be renewed.
//
// If the refresh token is rejected (invalid_grant), the error wraps
// ErrReloginRequired and the stored credential is kept until the user logs in again.
// Before reporting that, the store is read again: another process may have
// rotated the refresh token in the meantime, and its result is used instead.
func (m *Manager) Token(ctx context.Context, id string) (string, error) {
	p, err := m.provider(id)
	if err != nil {
		return "", err
	}

	lock := m.lockFor(id)
	lock.Lock()
	defer lock.Unlock()

	c, err := m.store.Get(id)
	if err != nil {
		return "", err
	}
	var refreshErr error
	if c != nil {
		if m.needsRefresh(c) {
			nc, err := p.Refresh(ctx, c)
			if err != nil && errors.Is(err, ErrInvalidGrant) {
				// Another process may have refreshed (and rotated the token) already.
				if cur, gerr := m.store.Get(id); gerr == nil && cur != nil &&
					cur.RefreshToken != c.RefreshToken && !m.needsRefresh(cur) {
					c, err = cur, nil
					nc = nil
				}
			}
			switch {
			case err == nil && nc != nil:
				nc.Provider = id
				if err := m.store.Put(nc); err != nil {
					return "", err
				}
				c = nc
			case err == nil:
				// c was replaced by the credential another process stored.
			case errors.Is(err, ErrInvalidGrant):
				refreshErr = fmt.Errorf("%s: %w: %v", id, ErrReloginRequired, err)
			case errors.Is(err, ErrReloginRequired):
				refreshErr = fmt.Errorf("%s: %w", id, err)
			default:
				refreshErr = fmt.Errorf("%s: refresh: %w", id, err)
				// Transient failure: the current token may still be good.
				if m.now().Before(c.ExpiresAt) {
					if tok := p.Bearer(c); tok != "" {
						return tok, nil
					}
				}
			}
		}
		if refreshErr == nil {
			if tok := p.Bearer(c); tok != "" {
				return tok, nil
			}
		}
	}

	for _, name := range m.envTokens[id] {
		if v := strings.TrimSpace(m.lookup(name)); v != "" {
			return v, nil
		}
	}
	if refreshErr != nil {
		return "", refreshErr
	}
	return "", fmt.Errorf("%s: %w", id, ErrNotLoggedIn)
}
