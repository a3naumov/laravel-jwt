<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature;

use A3Naumov\JwtAuth\Laravel\Tests\Support\HttpTestCase;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Support\Facades\DB;

final class AccessTokenTest extends HttpTestCase
{
    public function testACustomRouteAuthenticatesWithTheConfiguredUserProvider(): void
    {
        $user = $this->user();
        $issued = app(TokenManager::class)->issue($user);

        self::assertSame(900, $issued->accessToken->ttl);
        self::assertNull($issued->refreshToken);
        $this->getJson('/protected', ['Authorization' => 'Bearer '.$issued->accessToken->value])
            ->assertOk()
            ->assertJsonPath('id', $user->jwtIdentifier());
        $this->getJson('/protected')->assertUnauthorized();
    }

    public function testAnExpiredTokenCannotAuthenticate(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());
        $this->clock->current = $issued->accessToken->expiresAt;

        $this->getJson('/protected', ['Authorization' => 'Bearer '.$issued->accessToken->value])
            ->assertUnauthorized();
    }

    public function testADeletedUserCannotAuthenticate(): void
    {
        $user = $this->user();
        $issued = app(TokenManager::class)->issue($user);
        DB::table('users')->where('id', $user->id)->delete();

        $this->getJson('/protected', ['Authorization' => 'Bearer '.$issued->accessToken->value])
            ->assertUnauthorized();
    }

    public function testTheAuthorizationHeaderIsTheOnlyTokenSource(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());

        $this->getJson('/protected?token='.$issued->accessToken->value, ['Authorization' => 'Basic '.$issued->accessToken->value])
            ->assertUnauthorized();
    }
}
