<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Support;

use A3Naumov\JwtAuth\Laravel\AuthenticatableProvider;
use A3Naumov\JwtAuth\Laravel\Credentials\LoginCredentials;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Database\Connection;

final readonly class TestAuthenticatableProvider implements AuthenticatableProvider
{
    public function __construct(
        private Connection $database,
        private Hasher $hasher,
    ) {
    }

    public function findByIdentifier(string $identifier): ?TestCustomer
    {
        $record = $this->database->table('users')->where('id', $identifier)->first();

        return null === $record ? null : new TestCustomer($record->id, $record->email);
    }

    public function verifyCredentials(#[\SensitiveParameter] LoginCredentials $credentials, bool $rehashPassword = false): ?TestCustomer
    {
        if ('email' !== $credentials->identifierKey) {
            return null;
        }

        $password = $credentials->password();
        $record = $this->database->table('users')->where('email', $credentials->identifier)->first();

        if (null === $record || !$this->hasher->check($password, $record->password)) {
            return null;
        }

        if ($rehashPassword && $this->hasher->needsRehash($record->password)) {
            $this->database->table('users')->where('id', $record->id)->update([
                'password' => $this->hasher->make($password),
            ]);
        }

        return new TestCustomer($record->id, $record->email);
    }
}
