# 02 — `anthropic` Provider (Claude Pro/Max)

## Identity

| Item | Value |
|---|---|
| Provider ID | `anthropic` |
| Constructor | `aiauth.NewAnthropic()` |
| Login path | `Manager.Login` (browser, authorization code + PKCE S256) |
| Device code | Not available |
| Credential used for requests | `AccessToken` (sent as bearer token) |

## Endpoints

| Purpose | URL |
|---|---|
| Authorization | `https://claude.ai/oauth/authorize` |
| Code exchange | `https://api.anthropic.com/v1/oauth/token` |
| Refresh | `https://platform.claude.com/v1/oauth/token` |
| Identity (bootstrap) | `https://api.anthropic.com/api/claude_cli/bootstrap` |

The public client ID and the callback port `54545` with path `/callback` are defined as constants in `anthropic.go`.

## Login flow

1. The library creates PKCE values and a `state`, then tries to open a listener on `127.0.0.1:54545`.
2. `OnAuth` receives the authorization URL with `code=true`, `response_type=code`, `code_challenge_method=S256`, and `redirect_uri=http://localhost:54545/callback`.
3. The user logs in and grants access in the browser.
4. The callback sends `code` and `state` to the listener. If the listener cannot be reached, the user pastes the result through `ManualInput`. The `code#state` format is also accepted.
5. The library exchanges the code at the token endpoint. The body is JSON with `grant_type`, `code`, `state`, `redirect_uri`, and `code_verifier`.
6. If the response does not include account details, the library fetches identity from the bootstrap endpoint. Errors from this step are ignored.

Login scopes: `org:create_api_key user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload`.

## Refresh

- JSON body: `grant_type=refresh_token`, `refresh_token`, `client_id`, `scope`.
- If the response contains a new `refresh_token`, it replaces the old one. Otherwise the old refresh token is kept.
- A credential without a refresh token returns `ErrReloginRequired`.

## Long-lived tokens

Setting `LongLived` on `Anthropic` requests a token valid for one year, with no refresh token. The scopes used are `user:inference user:profile`. When the token expires, the user must log in again.

```go
p := aiauth.NewAnthropic()
p.LongLived = true
m := aiauth.NewManager(store, aiauth.WithProvider(p))
```

## Environment variables

Default order for `anthropic`:

1. `ANTHROPIC_OAUTH_TOKEN`
2. `ANTHROPIC_API_KEY`

These are used only when no usable stored credential exists.

## Notes

- **Terms of service.** Make sure that using a subscription token in your own application complies with Anthropic's current terms. If in doubt, use an API key.
- **Accounts and organizations.** Each organization or workspace counts as a separate account. The library stores `AccountID`, `Email`, `OrgID`, and `OrgName` from the available responses.
- **Refresh endpoint differs from the code exchange endpoint.** This follows the constants in the source code. If the server changes it, update `RefreshURL`.
