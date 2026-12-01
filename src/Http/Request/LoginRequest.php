<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Http\Request;

use A3Naumov\JwtAuth\Laravel\Config\CredentialsConfig;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Http\InvalidLoginPayload;
use A3Naumov\JwtAuth\Laravel\Exception\Http\ResponseCreationFailed;
use A3Naumov\JwtAuth\Laravel\Http\Response\JsonResponseFactory;
use Illuminate\Contracts\Validation\Factory as ValidationFactory;
use Illuminate\Http\Request;

final readonly class LoginRequest
{
    public function __construct(
        private CredentialsConfig $config,
        private ValidationFactory $validation,
    ) {
    }

    /**
     * @return array<string, string>
     *
     * @throws InvalidConfiguration
     * @throws InvalidLoginPayload
     * @throws ResponseCreationFailed
     */
    public function credentials(Request $request): array
    {
        $identifierField = $this->config->identifierField();
        $passwordField = $this->config->passwordField();

        // Read the original value so Laravel's trimming middleware cannot alter a renamed password field.
        $decoded = $request->isJson() ? json_decode($request->getContent(), associative: true) : null;
        $data = is_array($decoded) ? $decoded : [];
        $validator = $this->validation->make($data, [
            $identifierField => ['required', 'string'],
            $passwordField => ['required', 'string'],
        ]);

        if ($validator->fails()) {
            $payload = [
                'message' => 'Invalid login payload.',
                'errors' => $validator->errors(),
            ];

            throw new InvalidLoginPayload(JsonResponseFactory::create($payload, 422));
        }

        $identifier = $data[$identifierField] ?? null;
        $password = $data[$passwordField] ?? null;

        if (!is_string($identifier) || !is_string($password)) {
            throw new InvalidConfiguration('Expected the validated JWT credentials to be strings.');
        }

        return [$this->config->identifierKey() => $identifier, 'password' => $password];
    }
}
