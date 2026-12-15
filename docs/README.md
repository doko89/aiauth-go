# aiauth Documentation

`aiauth` is a Go library for logging in to subscription-based AI model providers. It stores credentials, refreshes tokens, and returns usable tokens for requests.

## Contents

| Document | Contents |
|---|---|
| [01-common-mechanics.md](01-common-mechanics.md) | Core concepts: Manager, Provider, Handler, and the login and token resolution flows |
| [02-anthropic.md](02-anthropic.md) | `anthropic` provider (Claude Pro/Max): browser OAuth + PKCE login |
| [03-openai-codex.md](03-openai-codex.md) | `openai-codex` provider (ChatGPT Plus/Pro): browser or device code login |
| [04-muse-code.md](04-muse-code.md) | `muse-code` provider: device code login, then exchange for an API key |
| [05-limitations.md](05-limitations.md) | Test status, limitations, and how to add your own provider or store |

## Summary

| Provider ID | Login type | Credential used for requests | Refresh |
|---|---|---|---|
| `anthropic` | Browser (authorization code + PKCE S256) | Access token | Yes, with refresh token |
| `openai-codex` | Browser, or device code | Access token | Yes, with refresh token |
| `muse-code` | Device code, then API key minting | API key | Not supported |

## Quick start

```go
import "github.com/doko89/aiauth-go"

path, _ := aiauth.DefaultFileStorePath() // <user config dir>/aiauth/auth.json
m := aiauth.NewManager(aiauth.NewFileStore(path))

h := aiauth.Handler{
    OnAuth: func(url, instructions string) {
        fmt.Println(instructions)
        fmt.Println(url)
    },
}

_, err := m.Login(ctx, "anthropic", h)
if err != nil {
    // handle the error; see 05-limitations.md and errors.go
}

tok, err := m.Token(ctx, "anthropic")
```

A full example with `ManualInput` (for machines without a browser) is in [01-common-mechanics.md](01-common-mechanics.md).

## How to read these docs

Each provider document follows the same structure:

1. Provider identity and login path
2. Endpoints and technical parameters
3. Step-by-step flow
4. Storage and refresh
5. Environment variable fallbacks
6. Notes and caveats

Endpoints, client IDs, and parameter names in these docs match the constants in the source code. If a provider changes its endpoints, update the constants in the corresponding provider file.
