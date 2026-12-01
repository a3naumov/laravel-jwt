<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http\Response;

use A3Naumov\JwtAuth\Laravel\Exception\Http\ResponseCreationFailed;
use Illuminate\Http\JsonResponse;

/** @internal */
final class JsonResponseFactory
{
    /**
     * @param array<array-key, mixed> $data
     * @param array<string, string>   $headers
     *
     * @throws ResponseCreationFailed
     */
    public static function create(array $data, int $status = 200, array $headers = []): JsonResponse
    {
        try {
            return new JsonResponse($data, $status, $headers);
        }
        catch (\InvalidArgumentException $exception) {
            throw new ResponseCreationFailed('Could not create the JWT JSON response.', previous: $exception);
        }
    }

    public static function serverError(\Throwable $exception): JsonResponse
    {
        rescue(static function () use ($exception): void {
            report($exception);
        }, report: false);

        return JsonResponse::fromJsonString('{"message":"Server Error"}', 500, ['Cache-Control' => 'no-store']);
    }
}
