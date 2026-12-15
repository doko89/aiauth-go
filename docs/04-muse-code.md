# 04 — `muse-code` Provider (Meta Muse Code)

## Identity

| Item | Value |
|---|---|
| Provider ID | `muse-code` |
| Constructor | `aiauth.NewMuseCode()` |
| Login path | `Manager.Login` (device code, then API key minting) |
| Credential used for requests | `APIKey` (the access token is only used to mint the key) |
| Refresh | Not supported |

## Endpoints

| Purpose | URL |
|---|---|
| Request device code | `https://auth.meta.com/oidc/device/authorization/` |
| Token polling | `https://auth.meta.com/oidc/device/token/` |
| Mint API key | `https://api.meta.ai/muse-code/key` |

All requests send the header `x-api-version: 1.0.0`.

## Login flow

1. The library requests a device code, sending `client_id` as form data.
2. `OnAuth` receives `verification_uri_complete` (or `verification_uri` if the former is empty) and the text `Enter code: <user_code>`.
3. The library polls with the grant type `urn:ietf:params:oauth:grant-type:device_code` until the server returns an access token.
   - `authorization_pending`: wait, then poll again.
   - `slow_down`: add 5 seconds to the interval.
   - `expired_token` or `access_denied`: the login fails.
4. The library calls `POST https://api.meta.ai/muse-code/key` with the access token as bearer and the body `{"onboard": true}`.
5. From the response, the library reads `api_key`, `user_id`, and `user_email`.
6. The credential is saved with `AccessToken` and `APIKey`.

## API key issuance

- If `is_subs_active` is `false`, the login fails with `ErrSubscriptionInactive`.
- If `api_key` is empty and the server requires payment (`require_payment` or `action_url`), the login fails with `ErrSubscriptionRequired`. The action URL from the server is included in the error message.
- The account identity comes from `user_id`. If it is empty, `user_email` is used.

## Refresh

`Refresh` always returns `ErrReloginRequired`. If the API key is no longer usable, the user must log in again.

## Notes

- **Do not confuse with third-party packages.** Some packages in the wider ecosystem use similar names. This library only implements the `muse-code` flow described above.
- **Interactive login.** If automated login fails, complete the device flow manually using the URL and code shown by `OnAuth`.
- **Two values in one credential.** The access token and API key are stored together. On re-login, the library exchanges a new token and mints a new key.
- **Rate limits.** The key minting endpoint can return 429. Avoid calling `Login` repeatedly in a short period.
