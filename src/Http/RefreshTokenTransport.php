<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Http\Request;
use InvalidArgumentException;

final readonly class RefreshTokenTransport
{
    public function __construct(private Repository $config)
    {
    }

    public function read(Request $request): ?string
    {
        $field = $this->config->get('jwt-auth.refresh.request_field');
        if (!is_string($field) || $field === '') {
            throw new InvalidArgumentException('The JWT refresh request field must be a nonempty name.');
        }

        $data = $request->isJson() ? json_decode($request->getContent(), associative: true) : null;
        $value = is_array($data) ? ($data[$field] ?? null) : null;

        return is_string($value) ? $value : null;
    }
}
