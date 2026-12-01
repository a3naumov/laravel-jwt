<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http\Controller;

use A3Naumov\JwtAuth\Laravel\Config\GuardConfig;
use A3Naumov\JwtAuth\Laravel\Exception\Http\InvalidLoginPayload;
use A3Naumov\JwtAuth\Laravel\Guard\JwtGuard;
use A3Naumov\JwtAuth\Laravel\Http\Request\LoginRequest;
use A3Naumov\JwtAuth\Laravel\Http\Response\JsonResponseFactory;
use A3Naumov\JwtAuth\Laravel\Http\Response\TokenResponseFactory;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Timebox;

final readonly class LoginController
{
    public function __construct(
        private LoginRequest $loginRequest,
        private AuthFactory $auth,
        private GuardConfig $guardConfig,
        private TokenManager $tokens,
        private TokenResponseFactory $responses,
    ) {
    }

    public function __invoke(Request $request): JsonResponse
    {
        try {
            $credentials = $this->loginRequest->credentials($request);
            $guard = JwtGuard::configured($this->auth, $this->guardConfig);

            $user = (new Timebox())->call(
                static fn () => $guard->verifiedUser($credentials, rehashPassword: true),
                200_000,
            );

            if (null === $user) {
                return JsonResponseFactory::create(['message' => 'Invalid credentials.'], 401);
            }

            return $this->responses->make($this->tokens->issue($user));
        }
        catch (InvalidLoginPayload $exception) {
            return $exception->render();
        }
        catch (\Throwable $exception) {
            return JsonResponseFactory::serverError($exception);
        }
    }
}
