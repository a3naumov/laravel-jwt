# Refresh sessions and logout

Set `refresh.enabled` to `true`, publish and run the migrations, and enable the routes you want to use.

```bash
php artisan vendor:publish --tag=jwt-auth-migrations
php artisan migrate
```

| Operation | Default route | Result |
| --- | --- | --- |
| Refresh | `POST /api/auth/refresh` | Returns a new access JWT and rotates the refresh token |
| Logout | `POST /api/auth/logout` | Revokes the refresh session and returns HTTP 204 |

## JSON transport

JSON is the default refresh transport. Login and refresh responses include `refresh_token` and `refresh_expires_in`. Send the refresh token in the configured `refresh.request_field` in a JSON POST to refresh or log out. Set `response.refresh_token` and `response.refresh_expires_in` to rename the response fields independently. For browser clients, see [HttpOnly refresh cookies](refresh-cookies.md).

## Lifetime and rotation

Each login creates its own refresh session. The database stores refresh token hashes and retains the rotation history until the session expires. Reusing a rotated token revokes its session, so clients should serialize refresh requests and save the latest token. Issued access JWTs remain usable until they expire after logout. Schedule `jwt-auth:prune` to remove expired sessions and their token history.

If pruning fails, `jwt-auth:prune` reports the exception through Laravel, prints an error message and exits with status 1.

Set `refresh.ttl` in seconds to control the session lifetime. The default is 14 days from login. With `refresh.sliding` enabled, a successful refresh extends expiration up to `refresh.max_ttl` from the original login. The default maximum is 30 days.

## Custom session services

Bind `A3Naumov\JwtAuth\Laravel\RefreshSession\RefreshSessionManager` in your application service provider to customize how sessions are opened, rotated, and revoked. For custom cleanup, bind `A3Naumov\JwtAuth\Laravel\RefreshSession\RefreshSessionPruner`, which is used by `jwt-auth:prune`.
