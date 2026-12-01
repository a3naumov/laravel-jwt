<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Exception\Http;

use A3Naumov\JwtAuth\Laravel\Exception\JwtAuthException;
use Illuminate\Contracts\Debug\ShouldntReport;
use Illuminate\Http\JsonResponse;

final class InvalidRefreshRequest extends JwtAuthException implements ShouldntReport
{
    public function render(): JsonResponse
    {
        $payload = json_encode(['message' => $this->getMessage()], JSON_INVALID_UTF8_SUBSTITUTE);

        return JsonResponse::fromJsonString(false !== $payload ? $payload : '{"message":"Invalid refresh request."}', 400);
    }
}
