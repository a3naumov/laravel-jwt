<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http;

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

    /**
     * @param \Closure(Request): Response $next
     */
    public function handle(Request $request, \Closure $next): Response
    {
        if (!$this->config->get('jwt-auth.refresh.enabled') || !$this->transport->usesCookie()) {
            return $next($request);
        }

        $allowed = $this->config->get('jwt-auth.refresh.cookie.allowed_origins') ?? [$this->applicationOrigin()];
        $origins = $request->headers->all('Origin');
        $origin = $origins[0] ?? null;
        if (1 !== count($origins) || null === $origin || !preg_match('~\Ahttps?://[^/?#@,\s]+\z~', $origin)
            || !is_array($allowed) || !in_array($origin, $allowed, true)) {
            return new JsonResponse(['message' => 'Untrusted request origin.'], 403);
        }

        return $next($request);
    }

    private function applicationOrigin(): ?string
    {
        $appUrl = $this->config->get('app.url');
        if (!is_string($appUrl)) {
            return null;
        }

        $url = parse_url($appUrl);
        $scheme = strtolower($url['scheme'] ?? '');
        if (!in_array($scheme, ['http', 'https'], true) || !isset($url['host'])) {
            return null;
        }

        $port = $url['port'] ?? null;
        $defaultPort = 'https' === $scheme ? 443 : 80;

        return $scheme.'://'.strtolower($url['host']).(null !== $port && $port !== $defaultPort ? ':'.$port : '');
    }
}
