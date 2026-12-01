<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http\Middleware;

use A3Naumov\JwtAuth\Laravel\Config\RefreshConfig;
use A3Naumov\JwtAuth\Laravel\Config\RefreshCookieConfig;
use A3Naumov\JwtAuth\Laravel\Enum\RefreshTransport;
use A3Naumov\JwtAuth\Laravel\Http\Response\JsonResponseFactory;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final readonly class RequireTrustedOrigin
{
    public function __construct(
        private RefreshConfig $refreshConfig,
        private RefreshCookieConfig $cookieConfig,
    ) {
    }

    /**
     * @param \Closure(Request): Response $next
     */
    public function handle(Request $request, \Closure $next): Response
    {
        try {
            if ($this->refreshConfig->enabled() && RefreshTransport::Cookie === $this->refreshConfig->transport()) {
                $origins = $request->headers->all('Origin');
                $origin = $origins[0] ?? null;

                if (1 !== count($origins) || null === $origin || !preg_match('~\Ahttps?://[^/?#@,\s]+\z~', $origin)
                    || !in_array($origin, $this->cookieConfig->allowedOrigins(), true)) {
                    return JsonResponseFactory::create(['message' => 'Untrusted request origin.'], 403);
                }
            }
        }
        catch (\Throwable $exception) {
            return JsonResponseFactory::serverError($exception);
        }

        return $next($request);
    }
}
