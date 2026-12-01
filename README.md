# Laravel JWT authentication

Bearer JWT authentication for Laravel 13 with rotating refresh tokens, HttpOnly cookie support, and custom user providers.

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

2. Set `JWT_AUTH_SECRET` to the generated value. Add the JWT guard to `guards` in `config/auth.php`.

   ```php
   'jwt' => ['driver' => 'jwt'],
   ```

3. Implement `Authenticatable` on your user entity.

   ```php
   use A3Naumov\JwtAuth\Laravel\Authenticatable;

   final readonly class Customer implements Authenticatable
   {
       public function __construct(private string $id)
       {
       }

       public function jwtIdentifier(): string
       {
           return $this->id;
       }
   }
   ```

   Bind your `CustomerAuthenticatableProvider` implementation in `AppServiceProvider::register()`. See the [integration guide](docs/custom-integration.md).

   ```php
   use A3Naumov\JwtAuth\Laravel\AuthenticatableProvider;
   use App\Auth\CustomerAuthenticatableProvider;

   // Inside AppServiceProvider::register()
   $this->app->bind(AuthenticatableProvider::class, CustomerAuthenticatableProvider::class);
   ```

4. Enable the built-in login route in `config/jwt-auth.php`.

   ```php
   'routes' => [
       'login' => [
           'enabled' => true,
       ],
   ],
   ```

   With the app running locally, log in with an existing account and copy `access_token` from the JSON response.

   ```bash
   curl --json '{"email":"customer@example.test","password":"your-password"}' \
     http://127.0.0.1:8000/api/auth/login
   ```

5. Add a protected route in `routes/web.php`.

   ```php
   use Illuminate\Http\Request;
   use Illuminate\Support\Facades\Route;

   Route::get('/api/me', static fn (Request $request) => [
       'id' => $request->user()?->getAuthIdentifier(),
   ])->middleware('auth:jwt');
   ```

   Send the access token from step 4 to the protected route.

   ```bash
   ACCESS_TOKEN='<access_token>'
   curl --header "Authorization: Bearer ${ACCESS_TOKEN}" \
     --header 'Accept: application/json' \
     http://127.0.0.1:8000/api/me
   ```

## Documentation

| Guide | What it covers |
| --- | --- |
| [Configuration reference](docs/configuration.md) | Every setting in `config/jwt-auth.php`, its default, and accepted values |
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
