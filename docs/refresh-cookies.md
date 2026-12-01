# HttpOnly refresh cookies

Enable [refresh sessions](refresh-sessions.md) and set `refresh.transport` to `cookie`. Login and refresh send the refresh credential in the cookie and keep `refresh_expires_in` in JSON to report the server-side lifetime. Logout expires the same cookie.

Configure `refresh.cookie` to change the name, path, domain, `Secure` flag or `SameSite` policy. The defaults are a host-only `jwt_refresh` cookie at `/` with `Secure` and `SameSite=Lax`. It expires with the session unless you configure a shorter cookie TTL. Keep the cookie path in scope for both refresh and logout.

## Browser origins

Cookie-mode auth endpoints require an `Origin` that matches the origin of `app.url` or an entry in `refresh.cookie.allowed_origins`. For a separate frontend origin, configure the same exact origin in Laravel CORS, enable credentialed requests, and include the auth paths in CORS coverage. A frontend on a different site requires `SameSite=None` and `Secure`.
