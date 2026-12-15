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

- **Live verification (2026-12-16):**
  - `anthropic`: browser login with a pasted code, token storage, and identity fields were confirmed against the real server.
  - `openai-codex`: browser login was confirmed against the real server. The device-code flow (`LoginDevice`) has not been tested live.
  - `muse-code`: the device flow reached the key-minting step, which returned `subscription inactive` for an account without an active subscription. A successful Muse login has not been confirmed yet.
  - Tests in this repo use `httptest` and only prove that the code matches the assumed shapes.
- **Assumptions still unverified:**
  - The Muse Code device flow uses form-encoded requests as defined in RFC 8628. The request shape is confirmed only up to the point where the subscription check runs.
  - The Codex `Originator` defaults to `aiauth-go`. The server accepted this value during the live browser login.
- **Terms of service (important).** This library signs in with the official client IDs of Claude Code and Codex CLI. Anthropic's terms do not allow using Claude subscription OAuth tokens in third-party applications, so accounts can be restricted and the client IDs can be revoked. Prefer an API key for anything shared or in production.
- **Terms of service, details.** [`docs/02-anthropic.md`](docs/02-anthropic.md) notes an unverified warning that Claude Code subscription tokens must not be used in third-party applications. Check each provider's terms before use.
- If several processes share one `FileStore`, a rotated refresh token is picked up from the store after `invalid_grant`, but there is no file lock, so simultaneous refreshes can still race.
- JWT signatures for Codex are not verified. Claims are used only to label accounts locally.
