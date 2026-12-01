# Laravel JWT authentication

`a3naumov/laravel-jwt` provides Bearer JWT authentication for Laravel 13 and PHP 8.5.

## Requirements

- PHP `^8.5` with the OpenSSL and Sodium extensions enabled.
- Laravel `^13.0`.
- Composer 2 with runtime API `^2.2`.
- A Laravel database connection with the corresponding PDO driver when refresh sessions are enabled.

## Quick start

1. Install the package, publish its configuration and generate a signing secret.

   ```bash
   composer require a3naumov/laravel-jwt
   php artisan vendor:publish --tag=jwt-auth-config
   php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'
   ```

2. Set `JWT_AUTH_SECRET` to the generated value. Add this entry to `guards` in `config/auth.php`. Use the name of your Laravel user provider if it differs from `users`.

   ```php
   'jwt' => ['driver' => 'jwt', 'provider' => 'users'],
   ```

3. Set `routes.login.enabled` to `true` in `config/jwt-auth.php`. Send a JSON `POST /api/auth/login` with `email` and `password` to get an `access_token`.

4. Apply `auth:jwt` to protected routes. Send `Authorization: Bearer <access_token>` and `Accept: application/json` when calling them.

## Documentation

| Guide | What it covers |
| --- | --- |
| [Access tokens and signing](docs/access-tokens.md) | Laravel guard, token lifetime, issuer, audience, and signing keys |
| [Login and route configuration](docs/routes.md) | Login fields, response field names, route paths, middleware, and rate limits |
| [Refresh sessions and logout](docs/refresh-sessions.md) | JSON refresh, token rotation, session expiry, and revocation |
| [HttpOnly refresh cookies](docs/refresh-cookies.md) | Cookie settings, trusted origins, and CORS |
| [Custom login and DDD integration](docs/custom-integration.md) | Issuing tokens from your own use case and adapting your user provider |
| [Running tests](docs/testing.md) | PHPUnit, Testbench, and SQLite |

## Testing

Run PHPUnit from the package root.

```bash
composer install
composer test
```

The functional tests boot Laravel through Testbench and use SQLite. The full suite, including concurrent refresh rotation, runs with the `pdo_sqlite` extension and default settings. See the [testing guide](docs/testing.md).

## License

This package is released under the [MIT License](LICENSE).
