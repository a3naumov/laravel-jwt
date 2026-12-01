# Laravel JWT authentication

`a3naumov/laravel-jwt` provides bearer JWT authentication for Laravel 13 and PHP 8.5. Use its configurable JSON login endpoint or issue tokens from your own authentication use case. Optional refresh sessions support JSON and HttpOnly cookies.

## Install

```bash
composer require a3naumov/laravel-jwt
php artisan vendor:publish --tag=jwt-auth-config
php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'
```

Set `JWT_AUTH_SECRET` to the generated value. Add a guard to `config/auth.php` using your Laravel user provider.

```php
'guards' => [
    'jwt' => ['driver' => 'jwt', 'provider' => 'users'],
],
```

Use `auth:jwt` on protected routes. Clients send `Authorization: Bearer <access_token>` and `Accept: application/json`. Laravel loads the authenticated user through your provider, and controllers can use `$request->user()`. To choose a different guard name, use it in the middleware and set `guard` in `config/jwt-auth.php`.

The default access token TTL is 15 minutes. Set `access.ttl` and `access.leeway` in seconds. The issuer and audience each default to `config('app.url')`. Set `JWT_AUTH_ISSUER` or `JWT_AUTH_AUDIENCE` to override them. For RSA signing, set `JWT_AUTH_ALGORITHM=RS256` and provide paths to the matching PEM files in `JWT_AUTH_PRIVATE_KEY` and `JWT_AUTH_PUBLIC_KEY`. Use `JWT_AUTH_KEY_PASSPHRASE` for a passphrase-protected private key.

## Login and routes

Enable `routes.login.enabled` in `config/jwt-auth.php` to accept `POST /api/auth/login` with a JSON body containing `email` and `password`. A successful response includes `access_token`, `token_type` and `expires_in`. The `credentials` settings map input field names to the identifier key your provider expects. The `response` settings rename the JSON output fields.

Each packaged route has independent `enabled`, `path`, `name` and `middleware` settings. The method is POST. A null middleware setting uses the `api` group and a separate rate limit per endpoint. Login defaults to 10 requests per minute and refresh and logout each default to 60. Supply a middleware list to use your own stack. Rebuild Laravel's config and route caches after changing these settings.

## Refresh sessions

Set `refresh.enabled` to true, publish and run the migrations, and enable the routes you want to use.

```bash
php artisan vendor:publish --tag=jwt-auth-migrations
php artisan migrate
```

| Operation | Default route | Result |
| --- | --- | --- |
| Refresh | `POST /api/auth/refresh` | Returns a new access JWT and rotates the refresh token |
| Logout | `POST /api/auth/logout` | Revokes the refresh session and returns HTTP 204 |

In JSON mode the response includes `refresh_token` and `refresh_expires_in`. Send the refresh token in the configured `refresh.request_field` in a JSON POST to refresh or log out. Set `response.refresh_token` and `response.refresh_expires_in` to rename the response fields independently.

Each login creates its own refresh session. The database stores refresh token hashes and retains the rotation history until the session expires. Reusing a rotated token revokes its session, so clients should serialize refresh requests and save the latest token. Issued access JWTs remain usable until they expire after logout. Schedule `jwt-auth:prune` to remove expired sessions and their token history.

Set `refresh.ttl` in seconds to control the session lifetime. The default is 14 days from login. With `refresh.sliding` enabled, a successful refresh extends expiration up to `refresh.max_ttl` from the original login. The default maximum is 30 days.

### Refresh with an HttpOnly cookie

Set `refresh.transport` to `cookie`. Login and refresh send the refresh credential in the cookie and keep `refresh_expires_in` in JSON to report the server-side lifetime. Logout expires the same cookie. Send browser requests with credentials enabled when the frontend uses a different origin.

Configure `refresh.cookie` to change the name, path, domain, `Secure` flag or `SameSite` policy. The defaults are a host-only `jwt_refresh` cookie at `/` with `Secure` and `SameSite=Lax`. It expires with the session unless you configure a shorter cookie TTL. Keep the cookie path in scope for both refresh and logout.

Cookie-mode auth endpoints require an `Origin` that matches the origin of `app.url` or an entry in `refresh.cookie.allowed_origins`. For a separate frontend origin, configure the same exact origin in Laravel CORS, enable credentialed requests, and include the auth paths in CORS coverage. A frontend on a different site requires `SameSite=None` and `Secure`.

## Use a custom login or DDD module

After your use case verifies credentials, pass its Laravel `Authenticatable` adapter to the package at your HTTP boundary. This example assumes `$authenticatedUser` is that adapter.

```php
use A3Naumov\JwtAuth\Laravel\Http\TokenResponseFactory;
use A3Naumov\JwtAuth\Laravel\TokenManager;

return app(TokenResponseFactory::class)->make(
    app(TokenManager::class)->issue($authenticatedUser),
);
```

Your domain can keep its own user entity and identifier type. Adapt the user to `Authenticatable` and implement or configure a Laravel `UserProvider` in your integration layer. The adapter's `getAuthIdentifier()` supplies a string or integer for the JWT subject. The provider retrieves the current user by that same identifier for protected requests and refresh. A DDD current-user port can read the Laravel guard and translate the ID back into a domain value object.

You can register the package's `RefreshController` and `LogoutController` on your own routes. If you implement those controllers, use `TokenManager::refresh()` and `TokenManager::revoke()` with the configured credential from `RefreshTokenTransport::read()`. Map `InvalidRefreshToken` to HTTP 401 and use `RefreshTokenTransport::clear()` to expire the cookie. Apply `A3Naumov\JwtAuth\Laravel\Http\RequireTrustedOrigin` to custom login, refresh and logout routes that use the cookie transport.

## Tests

```bash
composer install
composer test
```

The functional suite boots Laravel through Testbench and uses SQLite in memory. To include the concurrent rotation test, set `JWT_TEST_PGSQL_HOST` for a disposable PostgreSQL database with `pdo_pgsql` available. Use `JWT_TEST_PGSQL_PORT`, `JWT_TEST_PGSQL_DATABASE`, `JWT_TEST_PGSQL_USERNAME` and `JWT_TEST_PGSQL_PASSWORD` to configure the connection. The database name and user default to `jwt_test`. The test creates and removes its own schema.
