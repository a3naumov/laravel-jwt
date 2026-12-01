<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http;

use Closure;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final readonly class RequireTrustedOrigin
{
    public function __construct(
        private Repository $config,
        private RefreshTokenTransport $transport,
    ) {
    }

    public function handle(Request $request, Closure $next): Response
    {
        if (!$this->config->get('jwt-auth.refresh.enabled') || !$this->transport->usesCookie()) {
            return $next($request);
        }

        $allowed = $this->config->get('jwt-auth.refresh.cookie.allowed_origins') ?? [$this->applicationOrigin()];
        $origins = $request->headers->all('Origin');
        if (count($origins) !== 1 || !preg_match('~\Ahttps?://[^/?#@,\s]+\z~', $origins[0])
            || !is_array($allowed) || !in_array($origins[0], $allowed, true)) {
            return new JsonResponse(['message' => 'Untrusted request origin.'], 403);
        }

        return $next($request);
    }

    private function applicationOrigin(): ?string
    {
        $url = parse_url((string) $this->config->get('app.url'));
        $scheme = strtolower($url['scheme'] ?? '');
        if (!in_array($scheme, ['http', 'https'], true) || !isset($url['host'])) {
            return null;
        }

        $port = $url['port'] ?? null;
        $defaultPort = $scheme === 'https' ? 443 : 80;

        return $scheme.'://'.strtolower($url['host']).($port !== null && $port !== $defaultPort ? ':'.$port : '');
    }
}
