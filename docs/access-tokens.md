# Access tokens and signing

Use `auth:jwt` on protected routes. Clients send `Authorization: Bearer <access_token>` and `Accept: application/json`. The guard loads the user through `AuthenticatableProvider`. Laravel exposes an adapter through `$request->user()`, and `JwtGuard::jwtUser()` exposes the original entity. To choose a different guard name, use it in `config/auth.php` and the route middleware, then set `guard` in `config/jwt-auth.php` to the same name. See the [integration guide](custom-integration.md).

The default access token TTL is 15 minutes. Set `access.ttl` and `access.leeway` in seconds. The issuer and audience each default to `config('app.url')`. Set `JWT_AUTH_ISSUER` or `JWT_AUTH_AUDIENCE` to override them.

HS256 is the default signing algorithm. Set `JWT_AUTH_SECRET` to a base64-encoded secret of at least 32 bytes. For RSA signing, set `JWT_AUTH_ALGORITHM=RS256` and provide paths to the matching PEM files in `JWT_AUTH_PRIVATE_KEY` and `JWT_AUTH_PUBLIC_KEY`. Use `JWT_AUTH_KEY_PASSPHRASE` for a passphrase-protected private key.
