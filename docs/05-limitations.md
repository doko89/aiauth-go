# 05 — Testing, Limitations, and Extension

## Testing

```sh
go test ./... -race
```

Tests use `httptest` and a fake sleep. They make no calls to real provider servers.

The tests show that the code matches the assumed request and response shapes. They do not show that the provider servers accept them.

## Verification status

- **Live results (2026-12-16):**
  - `anthropic`: browser login with a pasted code works against the real server. Token storage and identity fields were confirmed.
  - `openai-codex`: browser login works against the real server. The device-code flow (`LoginDevice`) has not been run live.
  - `muse-code`: the device flow reached key minting, which returned `subscription inactive` for an account without an active subscription. A successful Muse login has not been confirmed.
- **Assumptions still not fully verified:**
  - The Muse Code device flow uses form-encoded requests as defined in RFC 8628. This is confirmed only up to the subscription check.
  - Anthropic endpoints and scopes may change without notice.
  - The Codex device flow, token refresh over time, and the refresh behavior after expiry have not been observed live.

## Limitations

- **Terms of service.** Subscription logins use a user's own account inside third-party applications. Check each provider's terms before using this in production. If in doubt, use an official API key.
- **Codex JWT signatures are not verified.** Claims are used only for local account labels. The server still verifies the token.
- **Storage is not encrypted.** `FileStore` writes JSON with mode `0600`. The file contains secrets, so do not commit it.
- **Single process.** The mutex protects only within one process. If several processes update the same file, coordination must happen outside the library.
- **Standard library only.** The library has no third-party dependencies and does not use cgo.

## Adding a provider

Implement `aiauth.Provider`:

```go
type Provider interface {
    ID() string
    Login(ctx context.Context, h Handler) (*Credential, error)
    Refresh(ctx context.Context, c *Credential) (*Credential, error)
    Bearer(c *Credential) string
}
```

If the provider also has a device code flow, add this method:

```go
func (p *MyProvider) LoginDevice(ctx context.Context, h Handler) (*Credential, error)
```

Register it with:

```go
m := aiauth.NewManager(store, aiauth.WithProvider(myProvider))
```

If the ID matches a built-in provider, the built-in one is replaced.

Conventions to follow:

- `Refresh` must not modify `c`. Return a new copy.
- If refresh is impossible, wrap `ErrReloginRequired`.
- If the server rejects a refresh with `invalid_grant`, wrap `ErrInvalidGrant` so that `Token` converts it to `ErrReloginRequired`.
- Use `Handler` to show URLs and codes. Do not print directly to stdout.

## Custom storage

Implement `aiauth.Store`:

```go
type Store interface {
    Get(provider string) (*Credential, error)  // (nil, nil) if not found
    Put(c *Credential) error                    // key: c.Provider
    Delete(provider string) error               // deleting a missing entry is not an error
}
```

Examples: an OS keychain, SQLite, or a secret manager.
