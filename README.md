# aiauth

Go library for logging in to subscription-based AI model providers. Full documentation is in [`docs/`](docs/README.md).

| Provider | ID | Login | Credential used |
|---|---|---|---|
| Anthropic (Claude Pro/Max) | `anthropic` | Browser, OAuth authorization code + PKCE S256 | Access token (+ refresh token) |
| OpenAI Codex (ChatGPT Plus/Pro) | `openai-codex` | Browser (`Login`) or device code (`LoginDevice`) | Access token (+ refresh token) |
| Meta Muse Code | `muse-code` | Device code, then exchange for an API key | Minted API key |

The library uses only the Go standard library.

## Usage

```go
import "github.com/doko89/aiauth-go"

path, _ := aiauth.DefaultFileStorePath() // ~/.config/aiauth/auth.json
m := aiauth.NewManager(aiauth.NewFileStore(path))

h := aiauth.Handler{
    OnAuth: func(url, instructions string) {
        fmt.Println(instructions)
        fmt.Println(url) // or open it in a browser
    },
    OnProgress: func(msg string) { fmt.Println(msg) },
    // Optional, for machines without a browser (SSH, containers):
    // It must return when ctx is done, otherwise a stray read keeps
    // consuming stdin after the browser callback has already won.
    ManualInput: func(ctx context.Context) (string, error) {
        type res struct {
            s   string
            err error
        }
        ch := make(chan res, 1)
        go func() {
            s, err := bufio.NewReader(os.Stdin).ReadString('\n')
            ch <- res{s, err}
        }()
        select {
        case r := <-ch:
            return r.s, r.err
        case <-ctx.Done():
            return "", ctx.Err()
        }
    },
}

// Browser login (default flow):
_, err := m.Login(ctx, "anthropic", h)

// Device code login (headless), for openai-codex:
_, err = m.LoginDevice(ctx, "openai-codex", h)

// Get a token for a request. Tokens are refreshed automatically 5 minutes before expiry.
tok, err := m.Token(ctx, "anthropic")
if errors.Is(err, aiauth.ErrReloginRequired) {
    // refresh was rejected (invalid_grant): ask the user to log in again
}
```

## Token resolution order

1. The stored credential. It is refreshed first if it expires within `RefreshWindow` (5 minutes). If the refresh fails for a transient reason and the token has not expired yet, the stored token is still returned.
2. Environment variables for the provider, in order (also used when the stored credential cannot be renewed):
   - `anthropic`: `ANTHROPIC_OAUTH_TOKEN`, then `ANTHROPIC_API_KEY`
   - `openai-codex`: `OPENAI_CODEX_OAUTH_TOKEN`

Change this with `aiauth.WithEnvTokens(provider, vars...)`.

## Storage

- `FileStore`: JSON, mode `0600`, written atomically. Contains secrets, so do not commit it.
- `MemoryStore`: in memory only, suitable for tests.
- You can implement your own `Store` (keychain, SQLite, etc.).

## Custom providers

Implement `aiauth.Provider` (`ID`, `Login`, `Refresh`, `Bearer`) and register it with `aiauth.WithProvider(p)`. A provider that also supports a device flow adds a `LoginDevice` method.

## Errors

Use `errors.Is` with the sentinel values in `errors.go`:

- `ErrNotLoggedIn`, `ErrUnknownProvider`, `ErrUnsupported`
- `ErrReloginRequired`, `ErrInvalidGrant`
- `ErrLoginCancelled`, `ErrDeviceTimeout`, `ErrCallbackUnavailable`
- `ErrSubscriptionInactive`, `ErrSubscriptionRequired`

Unexpected non-2xx HTTP responses are returned as `*aiauth.HTTPError`.

## Tests

```sh
go test ./... -race
```

Tests use `httptest` and a fake sleep. They make no calls to real servers.

## Limitations

### Verification status

Tests use `httptest` and a fake sleep. They show that the code matches the assumed request and response shapes. They do not show that the provider servers accept them. Live results from 2026-12-16:

| Provider | Confirmed live | Not yet confirmed live |
|---|---|---|
| `anthropic` | Browser login with a pasted code, token storage, identity fields | Refresh over time, behavior after expiry |
| `openai-codex` | Browser login | Device code flow (`LoginDevice`), refresh over time |
| `muse-code` | Device flow up to key minting, which returned `subscription inactive` for an account without a subscription | A successful login end to end |

### Unverified assumptions

- **Muse Code device flow:** form-encoded requests follow RFC 8628. This is confirmed only up to the subscription check.
- **Anthropic:** endpoints and scopes may change without notice.
- **Codex `Originator`:** defaults to `aiauth-go`. The server accepted this value during the live browser login.

### Terms of service

This library signs in with the official client IDs of Claude Code and Codex CLI. Anthropic's terms do not allow using Claude subscription OAuth tokens in third-party applications, so accounts can be restricted and the client IDs can be revoked. Subscription logins also use a user's own account inside third-party applications. Check each provider's terms before use. Prefer an API key for anything shared or in production. See [`docs/02-anthropic.md`](docs/02-anthropic.md).

### Storage and concurrency

- `FileStore` is not encrypted. It is JSON with mode `0600` and contains secrets, so do not commit it.
- Refreshes are serialized per provider inside one process only. There is no file lock, so separate processes sharing one `FileStore` can still refresh at the same time. After `invalid_grant`, a rotated refresh token is picked up from the store, but a simultaneous refresh can still fail.
- Coordinating several processes must happen outside the library.

### Tokens

- Codex JWT signatures are not verified. Claims are used only to label accounts locally. The server still verifies the token.
- Muse Code does not support refresh. Its API key is used as the bearer token, and an unusable credential requires logging in again.
- Tokens from environment variables are not refreshed by the library.

### Scope

- The library uses only the Go standard library and does not use cgo.
- Only the three providers above are built in. Others can be added (see [`docs/05-limitations.md`](docs/05-limitations.md)).
