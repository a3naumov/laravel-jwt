# Login and route configuration

Enable `routes.login.enabled` in `config/jwt-auth.php` to accept `POST /api/auth/login` with a JSON body containing `email` and `password`. A successful response includes `access_token`, `token_type` and `expires_in`.

Set `credentials.identifier_field` and `credentials.password_field` to change the JSON input names. The login route passes the submitted identifier and password to the provider in a `LoginCredentials` object. The `response` settings rename the JSON output fields.

Each packaged route has independent `enabled`, `path`, `name` and `middleware` settings. The method is POST. A null middleware setting uses the `api` group and a separate rate limit per endpoint. Supply a middleware list to use your own stack.

| Route setting | Default path | Default name | Default limit |
| --- | --- | --- | --- |
| `routes.login` | `/api/auth/login` | `jwt-auth.login` | 10 requests per minute |
| `routes.refresh` | `/api/auth/refresh` | `jwt-auth.refresh` | 60 requests per minute |
| `routes.logout` | `/api/auth/logout` | `jwt-auth.logout` | 60 requests per minute |

All routes are disabled by default. The refresh and logout routes also require enabled [refresh sessions](refresh-sessions.md). Rebuild Laravel's config and route caches after changing these settings.

Invalid login payloads return HTTP 422. Incorrect credentials and invalid refresh tokens return HTTP 401. If a configured route fails while processing a request, the package reports the exception through Laravel and returns HTTP 500 with the JSON message `Server Error`.

## JSON 401 responses on protected routes

On a route protected by `auth:jwt`, Laravel's `auth` middleware checks the package's JWT guard. When the guard rejects a request that Laravel does not recognize as expecting JSON, the middleware tries to redirect it to the named `login` route. An API without that named route can return HTTP 500 with `Route [login] not defined.` [Laravel authentication documentation](https://laravel.com/docs/13.x/authentication#redirecting-unauthenticated-users)

Clients can send `Accept: application/json` to get a JSON `401 Unauthorized` for a missing or invalid access token. To return the same response even when clients omit `Accept` or send `Accept: */*`, configure the authentication redirect and exception format for your API prefix.

In a modular application, put the middleware and its binding in your auth module. This middleware disables the redirect for `/api` and its descendants and delegates the web redirect to Laravel.

```php
<?php

namespace App\Auth\Middleware;

use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Http\Request;

final class AuthenticateApiRequests extends Authenticate
{
    protected function redirectTo(Request $request): ?string
    {
        return $request->is('api', 'api/*') ? null : parent::redirectTo($request);
    }
}
```

In your module's registered service provider, bind Laravel's middleware to the subclass so existing routes can use `auth:jwt`. Add the API prefix to your application's JSON exception policy. If you already configure that policy, add the prefix to your existing callback. [Laravel error handling documentation](https://laravel.com/docs/13.x/errors#rendering-exceptions-as-json)

```php
<?php

namespace App\Auth;

use App\Auth\Middleware\AuthenticateApiRequests;
use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Foundation\Exceptions\Handler;
use Illuminate\Http\Request;
use Illuminate\Support\ServiceProvider;

final class AuthServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->bind(Authenticate::class, AuthenticateApiRequests::class);
    }

    public function boot(): void
    {
        $this->callAfterResolving(ExceptionHandler::class, static function (Handler $handler): void {
            $handler->shouldRenderJsonWhen(
                static fn (Request $request): bool => $request->is('api', 'api/*') || $request->expectsJson(),
            );
        });
    }
}
```

Use the same prefix in both checks. Verify the behavior by requesting a protected route without an access token or an `Accept` header.

```sh
curl -i -H 'Accept:' http://localhost/api/account
```
