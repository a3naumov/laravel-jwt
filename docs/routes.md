# Login and route configuration

Enable `routes.login.enabled` in `config/jwt-auth.php` to accept `POST /api/auth/login` with a JSON body containing `email` and `password`. A successful response includes `access_token`, `token_type` and `expires_in`.

Set `credentials.identifier_field` and `credentials.password_field` to change the JSON input names. The login route passes the submitted values to the provider in a `LoginCredentials` object. Set `credentials.identifier_key` to choose the object's `identifierKey` for lookup. The `response` settings rename the JSON output fields.

Each packaged route has independent `enabled`, `path`, `name` and `middleware` settings. The method is POST. A null middleware setting uses the `api` group and a separate rate limit per endpoint. Supply a middleware list to use your own stack.

| Route setting | Default path | Default name | Default limit |
| --- | --- | --- | --- |
| `routes.login` | `/api/auth/login` | `jwt-auth.login` | 10 requests per minute |
| `routes.refresh` | `/api/auth/refresh` | `jwt-auth.refresh` | 60 requests per minute |
| `routes.logout` | `/api/auth/logout` | `jwt-auth.logout` | 60 requests per minute |

All routes are disabled by default. The refresh and logout routes also require enabled [refresh sessions](refresh-sessions.md). Rebuild Laravel's config and route caches after changing these settings.

Invalid login payloads return HTTP 422. Incorrect credentials and invalid refresh tokens return HTTP 401. If a configured route fails while processing a request, the package reports the exception through Laravel and returns HTTP 500 with the JSON message `Server Error`.
