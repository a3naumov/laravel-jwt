<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Exception\Http;

use A3Naumov\JwtAuth\Laravel\Exception\JwtAuthException;
use Illuminate\Contracts\Debug\ShouldntReport;
use Illuminate\Http\JsonResponse;

final class InvalidLoginPayload extends JwtAuthException implements ShouldntReport
{
    public function __construct(private readonly JsonResponse $response)
    {
        parent::__construct('Invalid login payload.');
    }

    public function render(): JsonResponse
    {
        return $this->response;
    }
}
