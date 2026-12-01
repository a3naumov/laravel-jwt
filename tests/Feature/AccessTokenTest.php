<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature;

use A3Naumov\JwtAuth\Laravel\Tests\Support\HttpTestCase;
use A3Naumov\JwtAuth\Laravel\TokenManager;

final class AccessTokenTest extends HttpTestCase
{
    public function testACustomRouteAuthenticatesWithTheConfiguredUserProvider(): void
    {
        $user = $this->user();
        $issued = app(TokenManager::class)->issue($user);

        self::assertSame(900, $issued->accessTtl);
        $this->getJson('/protected', ['Authorization' => 'Bearer '.$issued->accessToken])
            ->assertOk()
            ->assertJsonPath('id', $user->getAuthIdentifier());
        $this->getJson('/protected')->assertUnauthorized();
    }

    public function testAnExpiredTokenCannotAuthenticate(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());
        $this->clock->current = $issued->accessExpiresAt;

        $this->getJson('/protected', ['Authorization' => 'Bearer '.$issued->accessToken])
            ->assertUnauthorized();
    }

    public function testADeletedUserCannotAuthenticate(): void
    {
        $user = $this->user();
        $issued = app(TokenManager::class)->issue($user);
        $user->delete();

        $this->getJson('/protected', ['Authorization' => 'Bearer '.$issued->accessToken])
            ->assertUnauthorized();
    }

    public function testTheAuthorizationHeaderIsTheOnlyTokenSource(): void
    {
        $issued = app(TokenManager::class)->issue($this->user());

        $this->getJson('/protected?token='.$issued->accessToken, ['Authorization' => 'Basic '.$issued->accessToken])
            ->assertUnauthorized();
    }
}
