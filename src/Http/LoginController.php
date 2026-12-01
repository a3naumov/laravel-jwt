<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http;

use A3Naumov\JwtAuth\Laravel\Internal\JwtGuard;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Validation\Factory;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Timebox;
use InvalidArgumentException;

final readonly class LoginController
{
    public function __construct(
        private Repository $config,
        private Factory $validation,
        private JwtGuard $guard,
        private TokenManager $tokens,
        private TokenResponseFactory $responses,
    ) {
    }

    public function __invoke(Request $request): JsonResponse
    {
        $settings = $this->config->get('jwt-auth.credentials');
        $identifierField = $settings['identifier_field'];
        $passwordField = $settings['password_field'];
        $identifierKey = $settings['identifier_key'];
        if (!is_string($identifierKey) || $identifierKey === '' || $identifierKey === 'password'
            || !is_string($identifierField) || !is_string($passwordField) || $identifierField === $passwordField
            || !preg_match('/\A[A-Za-z_][A-Za-z0-9_-]*\z/', $identifierField)
            || !preg_match('/\A[A-Za-z_][A-Za-z0-9_-]*\z/', $passwordField)) {
            throw new InvalidArgumentException('JWT credential field names must be distinct top-level fields.');
        }

        // Read the original value so Laravel's trimming middleware cannot alter a renamed password field.
        $data = $request->isJson() ? json_decode($request->getContent(), associative: true) : null;
        $validator = $this->validation->make(is_array($data) ? $data : [], [
            $identifierField => ['required', 'string'],
            $passwordField => ['required', 'string'],
        ]);
        if ($validator->fails()) {
            return new JsonResponse(['message' => 'Invalid login payload.', 'errors' => $validator->errors()], 422);
        }

        $input = $validator->validated();
        $credentials = [$identifierKey => $input[$identifierField], 'password' => $input[$passwordField]];
        $user = (new Timebox())->call(
            fn () => $this->guard->verifiedUser($credentials, rehashPassword: true),
            200_000,
        );

        if ($user === null) {
            return new JsonResponse(['message' => 'Invalid credentials.'], 401);
        }

        return $this->responses->make($this->tokens->issue($user));
    }
}
