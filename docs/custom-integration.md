# Custom login and DDD integration

## User entity and provider

Implement the package's `Authenticatable` interface on your domain entity. Use a stable, nonempty string or integer identifier. The package stores its string representation in the JWT subject and in refresh sessions.

Implement `AuthenticatableProvider` in your integration layer.

- `findByIdentifier(string $identifier): ?Authenticatable` loads the matching entity by its canonical string identifier. Return `null` if the user no longer exists.
- `verifyCredentials(LoginCredentials $credentials, bool $rehashPassword = false): ?Authenticatable` verifies credentials and returns the authenticated entity or `null` for invalid credentials. `LoginCredentials` exposes the configured `identifierKey`, the submitted `identifier`, and the password through `password()`. The built-in login sets `$rehashPassword` to `true` so providers can upgrade stored hashes when needed. Report verification or persistence failures by throwing `Exception\Auth\UserProviderFailed`.

When upgrading an array-based provider, change the parameter type to `A3Naumov\JwtAuth\Laravel\Credentials\LoginCredentials` and use its properties and getter for credential lookup. Direct callers of `JwtGuard::verifiedUser()` can build the DTO with `app(LoginCredentialsFactory::class)->create($identifier, $password)` using `A3Naumov\JwtAuth\Laravel\Credentials\LoginCredentialsFactory`. Laravel's `Guard::validate()` accepts an array with the configured identifier key and `password`.

### Example provider

This example uses the standard Laravel `users` table and the default `email` and `password` credential keys. You can adapt the queries to your domain repository.

Create `app/Auth/Customer.php`.

```php
<?php

declare(strict_types=1);

namespace App\Auth;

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

Create `app/Auth/CustomerAuthenticatableProvider.php`.

```php
<?php

declare(strict_types=1);

namespace App\Auth;

use A3Naumov\JwtAuth\Laravel\AuthenticatableProvider;
use A3Naumov\JwtAuth\Laravel\Credentials\LoginCredentials;
use A3Naumov\JwtAuth\Laravel\Exception\Auth\UserProviderFailed;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Database\Connection;

final readonly class CustomerAuthenticatableProvider implements AuthenticatableProvider
{
    public function __construct(
        private Connection $database,
        private Hasher $hasher,
    ) {
    }

    public function findByIdentifier(string $identifier): ?Customer
    {
        try {
            $user = $this->database->table('users')->where('id', $identifier)->first();

            return null === $user ? null : new Customer((string) $user->id);
        } catch (\Throwable $exception) {
            throw new UserProviderFailed('Could not load the customer.', previous: $exception);
        }
    }

    public function verifyCredentials(#[\SensitiveParameter] LoginCredentials $credentials, bool $rehashPassword = false): ?Customer
    {
        if ('email' !== $credentials->identifierKey) {
            return null;
        }

        $password = $credentials->password();

        try {
            $user = $this->database->table('users')->where('email', $credentials->identifier)->first();

            if (null === $user || !$this->hasher->check($password, $user->password)) {
                return null;
            }

            if ($rehashPassword && $this->hasher->needsRehash($user->password)) {
                $this->database->table('users')
                    ->where('id', $user->id)
                    ->where('password', $user->password)
                    ->update(['password' => $this->hasher->make($password)]);
            }

            return new Customer((string) $user->id);
        } catch (\Throwable $exception) {
            throw new UserProviderFailed('Could not verify customer credentials.', previous: $exception);
        }
    }
}
```

Register your provider in the application's service provider.

```php
use A3Naumov\JwtAuth\Laravel\AuthenticatableProvider;
use App\Auth\CustomerAuthenticatableProvider;

// In AppServiceProvider::register()
$this->app->bind(AuthenticatableProvider::class, CustomerAuthenticatableProvider::class);
```

Configure the JWT guard as `'jwt' => ['driver' => 'jwt']` in `config/auth.php`. When migrating from a Laravel user provider, remove the JWT guard's `provider` entry and bind your `AuthenticatableProvider`. Your provider can use Eloquent or a domain repository to load users.

## Issue tokens from a custom login

After your use case verifies credentials, pass the authenticated `Customer` to the token manager.

```php
use A3Naumov\JwtAuth\Laravel\Http\Response\TokenResponseFactory;
use A3Naumov\JwtAuth\Laravel\TokenManager;

$issued = app(TokenManager::class)->issue($customer);

return app(TokenResponseFactory::class)->make($issued);
```

Both `issue()` and `refresh()` return a `Token\IssuedTokens` DTO. Its `accessToken` property holds a `Token\AccessToken` DTO. Its `refreshToken` property holds a `Token\RefreshToken` DTO or `null` when issuing tokens with refresh disabled. Each token exposes `value`, `expiresAt` and `ttl` in seconds.

The package binds the `TokenManager` interface to `A3Naumov\JwtAuth\Laravel\Token\AuthTokenManager`. To supply your own implementation, bind it to the interface in your application's service provider.

## Read the authenticated customer

On routes protected by `auth:jwt`, Laravel exposes a `LaravelJwtUserAdapter` through `$request->user()`. Use `JwtGuard::jwtUser()` to read the entity returned by your provider. The adapter also exposes the same entity through `jwtUser()`.

```php
use A3Naumov\JwtAuth\Laravel\Guard\JwtGuard;

$guard = auth()->guard('jwt');
$customer = $guard instanceof JwtGuard ? $guard->jwtUser() : null;
```

## Custom refresh and logout routes

You can register `RefreshController` and `LogoutController` from `A3Naumov\JwtAuth\Laravel\Http\Controller` on your own routes. If you implement those controllers, use `TokenManager::refresh()` and `TokenManager::revoke()` with the configured credential from `RefreshTokenTransport::read()`. Map `A3Naumov\JwtAuth\Laravel\Exception\Refresh\InvalidRefreshToken` to HTTP 401 and use `RefreshTokenTransport::clear()` to expire the cookie. The transport class is in `A3Naumov\JwtAuth\Laravel\Http\Transport`.

Apply `A3Naumov\JwtAuth\Laravel\Http\Middleware\RequireTrustedOrigin` to custom login, refresh and logout routes that use the [cookie transport](refresh-cookies.md).

## Exceptions

Catch `A3Naumov\JwtAuth\Laravel\Exception\JwtAuthException` to handle any package exception at your integration boundary. Specific exception types are grouped under `Exception\Config`, `Exception\Auth`, `Exception\Token`, `Exception\Refresh` and `Exception\Http`. Wrapped failures retain their original cause in `getPrevious()`.
