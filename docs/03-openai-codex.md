# 03 — `openai-codex` Provider (ChatGPT Plus/Pro)

## Identity

| Item | Value |
|---|---|
| Provider ID | `openai-codex` |
| Constructor | `aiauth.NewCodex()` |
| Login path | `Manager.Login` (browser, PKCE S256) or `Manager.LoginDevice` (device code) |
| Credential used for requests | `AccessToken` (sent as bearer token) |

## Endpoints

| Purpose | URL |
|---|---|
| Browser authorization | `https://auth.openai.com/oauth/authorize` |
| Code exchange and refresh | `https://auth.openai.com/oauth/token` |
| Device code: request code | `https://auth.openai.com/api/accounts/deviceauth/usercode` |
| Device code: polling | `https://auth.openai.com/api/accounts/deviceauth/token` |
| Device verification page | `https://auth.openai.com/codex/device` |

Scopes: `openid profile email offline_access api.connectors.read api.connectors.invoke`.

## Browser login

1. The library tries port `1455`, then `1457`, on `127.0.0.1`. OpenAI accepts only these two loopback ports for this client, so random ports are not tried.
2. `redirect_uri` is `http://localhost:<port>/auth/callback`.
3. Additional parameters: `id_token_add_organizations=true`, `codex_cli_simplified_flow=true`, `originator`.
4. After the callback, the library exchanges the code using `code_verifier`.

If both ports are in use, `Login` returns `ErrCallbackUnavailable` unless `ManualInput` is set.

## Device code login

Suitable for machines without a browser, or networks that block the callback.

1. The library requests a `device_auth_id` and `user_code`.
2. `OnAuth` receives `https://auth.openai.com/codex/device` and the text `Enter code: <user_code>`.
3. The library polls the server. A `403` or `404` response means authorization is still pending.
4. Once approved, the server returns an `authorization_code` and `code_verifier`. The library exchanges them for tokens using the fixed `redirect_uri` `https://auth.openai.com/deviceauth/callback`.

## JWT claims

The access token and ID token are decoded without signature verification. The values are used only to fill local labels:

- `chatgpt_account_id` becomes `AccountID`
- The email from the profile claim becomes `Email` (lowercased)
- `chatgpt_plan_type` is stored as `OrgName` at first login

Signature verification is performed by the server, not by the library.

## Refresh

- Form body: `grant_type=refresh_token`, `refresh_token`, `client_id`.
- If the response does not include a new refresh token, the old one is kept.
- Organization fields (`OrgID`, `OrgName`) carry over from the first login and are not changed on refresh.

## Environment variables

| Variable | Description |
|---|---|
| `OPENAI_CODEX_OAUTH_TOKEN` | An access token obtained outside the library. Used when no usable stored credential exists. |

## Notes

- **Choose the correct workspace.** If the ChatGPT account has several workspaces or organizations, the browser approval page asks for a choice. Each choice produces a separate credential.
- **Originator.** The `originator` parameter defaults to `aiauth-go`. The `Originator` field on `Codex` can be changed. The server may restrict accepted values.
- **403 on browser callback.** If the browser callback is rejected with 403, try `LoginDevice`.
