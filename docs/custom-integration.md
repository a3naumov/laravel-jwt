# Custom login and DDD integration

After your use case verifies credentials, pass its Laravel `Authenticatable` adapter to the package at your HTTP boundary. This example assumes `$authenticatedUser` is that adapter.

```php
use A3Naumov\JwtAuth\Laravel\Http\TokenResponseFactory;
use A3Naumov\JwtAuth\Laravel\TokenManager;

return app(TokenResponseFactory::class)->make(
    app(TokenManager::class)->issue($authenticatedUser),
);
```

Your domain can keep its own user entity and identifier type. Adapt the user to `Authenticatable` and implement or configure a Laravel `UserProvider` in your integration layer. The adapter's `getAuthIdentifier()` supplies a string or integer for the JWT subject. The provider retrieves the current user by that same identifier for protected requests and refresh. A DDD current-user port can read the Laravel guard and translate the ID back into a domain value object.

## Custom refresh and logout routes

You can register the package's `RefreshController` and `LogoutController` on your own routes. If you implement those controllers, use `TokenManager::refresh()` and `TokenManager::revoke()` with the configured credential from `RefreshTokenTransport::read()`. Map `InvalidRefreshToken` to HTTP 401 and use `RefreshTokenTransport::clear()` to expire the cookie. Apply `A3Naumov\JwtAuth\Laravel\Http\RequireTrustedOrigin` to custom login, refresh and logout routes that use the [cookie transport](refresh-cookies.md).
