# Access tokens and signing

Use `auth:jwt` on protected routes. Clients send `Authorization: Bearer <access_token>` and `Accept: application/json`. The guard loads the user through `AuthenticatableProvider`. Laravel exposes an adapter through `$request->user()`, and `JwtGuard::jwtUser()` exposes the original entity. To choose a different guard name, use it in `config/auth.php` and the route middleware, then set `guard` in `config/jwt-auth.php` to the same name. See the [integration guide](custom-integration.md).

The default access token TTL is 15 minutes. Set `access.ttl` and `access.leeway` in seconds. The issuer and audience each default to `config('app.url')`. Set `JWT_AUTH_ISSUER` or `JWT_AUTH_AUDIENCE` to override them.

## RSA signing

RS256 is the default signing algorithm. Generate a 2048-bit RSA key pair from your Laravel application's root.

```bash
php artisan jwt-auth:generate-keypair
```

The default paths are `storage/app/private/jwt/private.pem` and `storage/app/private/jwt/public.pem`. Set `JWT_AUTH_PRIVATE_KEY` and `JWT_AUTH_PUBLIC_KEY` to use other paths or an existing pair. The command writes to the same paths that the package reads at runtime. It exits with an error if either destination already exists and preserves the existing files.

Set `JWT_AUTH_KEY_PASSPHRASE` before generation to encrypt the private key. Supply the same passphrase when the application signs tokens. Store the private key and its passphrase outside version control. In containers, use persistent storage or mount the keys at paths readable by the PHP process.

## HS256 and existing installations

To keep HS256, set `JWT_AUTH_ALGORITHM=HS256` and supply `JWT_AUTH_SECRET` as a base64-encoded secret of at least 32 bytes.

To move an existing application to RS256, set `JWT_AUTH_ALGORITHM=RS256` and configure both PEM paths explicitly if your previously published config has empty defaults. Generate or supply the new pair before enabling RS256 for requests. Rebuild the Laravel configuration cache after updating the signing settings. Access tokens issued with HS256 will be rejected after the switch. Clients can use a valid refresh session to obtain a new access token or log in again.
