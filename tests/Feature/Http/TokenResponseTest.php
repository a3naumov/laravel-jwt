<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature\Http;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Tests\Support\RefreshTestCase;
use Illuminate\Support\Facades\Exceptions;
use PHPUnit\Framework\Attributes\Medium;

#[Medium]
final class TokenResponseTest extends RefreshTestCase
{
    public function testLoginHandlesDuplicateTokenResponseFieldNames(): void
    {
        config()->set('jwt-auth.response.refresh_token', 'access_token');
        $user = $this->user();
        $this->withoutExceptionHandling();
        Exceptions::fake();

        $this->postJson('/api/auth/login', ['email' => $user->email, 'password' => 'test-password'])
            ->assertInternalServerError()
            ->assertExactJson(['message' => 'Server Error']);

        Exceptions::assertReported(InvalidConfiguration::class);
    }
}
