# Configuration reference

Publish the package configuration to your Laravel application.

```bash
php artisan vendor:publish --tag=jwt-auth-config
```

Edit `config/jwt-auth.php` in your application. The package fills in omitted fields from its defaults. The tables use Laravel's dot notation within the `jwt-auth` configuration group, so Laravel reads `access.ttl` as `config('jwt-auth.access.ttl')`. All durations are in whole seconds.

The signing algorithm, refresh transport, and SameSite settings accept strings or cases from `SigningAlgorithm`, `RefreshTransport`, and `CookieSameSite` in `A3Naumov\JwtAuth\Laravel\Enum`. Use the string value for `JWT_AUTH_ALGORITHM` in `.env`.

## Guard

| Field | Default | Accepted values and behavior |
| --- | --- | --- |
| `guard` | `'jwt'` | Name of the guard in `config/auth.php` using the `jwt` driver. Use the same name in route middleware, such as `auth:jwt`. Bind `AuthenticatableProvider` in your application container. |

## Access tokens

| Field | Default | Environment variable | Accepted values and behavior |
| --- | --- | --- | --- |
| `access.algorithm` | `'RS256'` | `JWT_AUTH_ALGORITHM` | `'RS256'` signs with an RSA private key and verifies with its public key. `'HS256'` signs and verifies with a shared secret. |
| `access.secret` | `null` | `JWT_AUTH_SECRET` | Required for HS256. A base64-encoded secret that decodes to at least 32 bytes. |
| `access.private_key` | `storage/app/private/jwt/private.pem` | `JWT_AUTH_PRIVATE_KEY` | Path to a readable RSA private PEM file of at least 2048 bits. |
| `access.public_key` | `storage/app/private/jwt/public.pem` | `JWT_AUTH_PUBLIC_KEY` | Path to the readable public PEM file matching the private key. |
| `access.passphrase` | `null` | `JWT_AUTH_KEY_PASSPHRASE` | Passphrase used to encrypt a private key during generation and unlock it when signing. Use `null` for an unencrypted key. |
| `access.issuer` | `null`, uses `app.url` | `JWT_AUTH_ISSUER` | Nonempty string used as the JWT `iss` claim and expected during validation. |
| `access.audience` | `null`, uses `app.url` | `JWT_AUTH_AUDIENCE` | Nonempty string added to the JWT `aud` claim and required during validation. |
| `access.ttl` | `900` (15 minutes) | | Positive integer. Lifetime of a newly issued access JWT. |
| `access.leeway` | `0` | | Nonnegative integer. Clock skew allowed when validating `iat`, `nbf`, and `exp`. |

## Login credentials

These settings control the built-in login endpoint. The JSON login fields must have distinct names. Each name starts with an ASCII letter or underscore and may also contain digits or hyphens.

| Field | Default | Accepted values and behavior |
| --- | --- | --- |
| `credentials.identifier_field` | `'email'` | Top-level JSON field that holds the login identifier. |
| `credentials.identifier_key` | `'email'` | Lookup key passed as `LoginCredentials::identifierKey` and used in arrays supplied to `Guard::validate()`. Use a nonempty string other than `password`, such as `username`. This can differ from the JSON field name. |
| `credentials.password_field` | `'password'` | Top-level JSON field that holds the password. The provider accesses the value through `LoginCredentials::password()`. |

## JSON responses

Use distinct, nonempty names for the fields emitted together. These settings rename the JSON fields. They apply to the built-in endpoints and to responses built with `TokenResponseFactory`.

| Field | Default | Value returned |
| --- | --- | --- |
| `response.access_token` | `'access_token'` | Signed access JWT. |
| `response.token_type` | `'token_type'` | The string `Bearer`. |
| `response.expires_in` | `'expires_in'` | Access token lifetime in seconds. |
| `response.refresh_token` | `'refresh_token'` | Refresh credential, emitted when refresh is enabled and uses the JSON transport. |
| `response.refresh_expires_in` | `'refresh_expires_in'` | Remaining server-side refresh session lifetime in seconds, emitted for either refresh transport. |

## Refresh sessions

| Field | Default | Accepted values and behavior |
| --- | --- | --- |
| `refresh.enabled` | `false` | Boolean. Enable to issue and store refresh tokens. Run the package migrations before enabling this option. Refresh and logout routes each have their own enable flag. |
| `refresh.transport` | `'json'` | `'json'` carries the refresh credential in the JSON request and response. `'cookie'` carries it in an HttpOnly cookie. |
| `refresh.request_field` | `'refresh_token'` | Nonempty string. Top-level JSON key read by refresh and logout in JSON mode. It can differ from the response field name. |
| `refresh.ttl` | `1_209_600` (14 days) | Positive integer. Initial refresh session lifetime. It also determines the extension window in sliding mode. |
| `refresh.sliding` | `false` | Boolean. `false` keeps the original session expiration. `true` extends expiration after a successful refresh, up to `refresh.max_ttl` from login. |
| `refresh.max_ttl` | `2_592_000` (30 days) | Integer at least as large as `refresh.ttl`. Limits the total session lifetime when sliding is enabled. |

For migration commands, token rotation, and cleanup, see [Refresh sessions and logout](refresh-sessions.md).

## Refresh cookies

These settings apply when `refresh.transport` is `'cookie'`. The package sets the `HttpOnly` attribute for every refresh cookie.

| Field | Default | Accepted values and behavior |
| --- | --- | --- |
| `refresh.cookie.name` | `'jwt_refresh'` | Nonempty cookie name. The package uses the same name when setting, reading, and clearing the cookie. |
| `refresh.cookie.ttl` | `null` | `null` follows the server-side session expiration. A positive integer limits the cookie lifetime from issuance or rotation, capped by the session expiration. |
| `refresh.cookie.path` | `'/'` | Cookie path. Use a path that covers both refresh and logout. `null` also resolves to `/`. |
| `refresh.cookie.domain` | `null` | A domain string scopes the cookie to that domain. `null` creates a host-only cookie. |
| `refresh.cookie.secure` | `true` | Boolean. `true` sets the `Secure` attribute for HTTPS. `false` allows local HTTP development. |
| `refresh.cookie.same_site` | `'lax'` | `'strict'` limits the cookie to same-site requests. `'lax'` also permits top-level cross-site navigations with safe methods such as GET. `'none'` permits cross-site requests and requires `refresh.cookie.secure` to be `true`. |
| `refresh.cookie.allowed_origins` | `null`, uses the origin of `app.url` | `null` allows the application origin. An array supplies the exact allowed HTTP or HTTPS origins for login, refresh, and logout. Include the scheme and any nondefault port, and omit paths and trailing slashes. An empty array denies all origins. |

For frontend credentials and CORS configuration, see [HttpOnly refresh cookies](refresh-cookies.md).

## Routes

Each of `routes.login`, `routes.refresh`, and `routes.logout` takes the same four fields. The package registers these routes as POST endpoints.

| Field within each route | Default | Accepted values and behavior |
| --- | --- | --- |
| `enabled` | `false` | Boolean. Refresh and logout also require `refresh.enabled`. |
| `path` | Varies by route | String. URI for the endpoint, relative to the application host. |
| `name` | Varies by route | String. Laravel route name, used by helpers such as `route()`. |
| `middleware` | `null` | `null` uses the `api` group and the endpoint's rate limit. A string or array replaces that default stack. The package's Origin check still applies in cookie mode. |

| Route | Default path | Default name | Default limit |
| --- | --- | --- | --- |
| `routes.login` | `/api/auth/login` | `jwt-auth.login` | 10 requests per minute |
| `routes.refresh` | `/api/auth/refresh` | `jwt-auth.refresh` | 60 requests per minute |
| `routes.logout` | `/api/auth/logout` | `jwt-auth.logout` | 60 requests per minute |

If your deployment caches configuration or routes, rebuild those caches after changing the package settings.

## Example with cookie refresh and custom paths

This example enables the packaged endpoints under `/api/session` and scopes the refresh cookie to that path.

```php
return [
    'access' => [
        'ttl' => 600,
    ],
    'refresh' => [
        'enabled' => true,
        'transport' => 'cookie',
        'cookie' => [
            'path' => '/api/session',
        ],
    ],
    'routes' => [
        'login' => ['enabled' => true, 'path' => '/api/session/login'],
        'refresh' => ['enabled' => true, 'path' => '/api/session/refresh'],
        'logout' => ['enabled' => true, 'path' => '/api/session/logout'],
    ],
];
```
