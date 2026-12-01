<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature\Http;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Tests\Support\RefreshTestCase;
use A3Naumov\JwtAuth\Laravel\TokenManager;
use Illuminate\Support\Facades\Exceptions;
use PHPUnit\Framework\Attributes\Medium;
use PHPUnit\Framework\Attributes\TestWith;

#[Medium]
final class CookieRefreshTest extends RefreshTestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('jwt-auth.refresh.transport', 'cookie');
    }

    public function testCookieLoginRefreshAndLogoutFollowTheConfiguredCookieScope(): void
    {
        config()->set([
            'jwt-auth.refresh.ttl' => 90,
            'jwt-auth.refresh.cookie.name' => 'app_refresh',
            'jwt-auth.refresh.cookie.ttl' => 60,
            'jwt-auth.refresh.cookie.path' => '/api/auth',
            'jwt-auth.refresh.cookie.domain' => 'example.test',
            'jwt-auth.refresh.cookie.same_site' => 'strict',
        ]);
        $user = $this->user();
        $this->withHeader('Origin', 'https://api.example.test')->withCredentials();
        $login = $this->postJson('/api/auth/login', ['email' => $user->email, 'password' => 'test-password'])
            ->assertOk()
            ->assertJsonPath('refresh_expires_in', 90)
            ->assertJsonMissingPath('refresh_token')
            ->assertPlainCookie('app_refresh');
        $cookie = $login->getCookie('app_refresh', decrypt: false);

        self::assertTrue($cookie->isHttpOnly());
        self::assertTrue($cookie->isSecure());
        self::assertSame('strict', $cookie->getSameSite());
        self::assertSame('example.test', $cookie->getDomain());
        self::assertSame('/api/auth', $cookie->getPath());
        self::assertSame($this->clock->current->getTimestamp() + 60, $cookie->getExpiresTime());
        $this->getJson('/protected', ['Authorization' => 'Bearer '.$login->json('access_token')])->assertOk();

        $this->postJson('/api/auth/refresh', ['refresh_token' => $cookie->getValue()])->assertUnauthorized();
        $this->clock->current = $this->clock->current->modify('+45 seconds');
        $refresh = $this->withUnencryptedCookie('app_refresh', $cookie->getValue())
            ->postJson('/api/auth/refresh')
            ->assertOk()
            ->assertPlainCookie('app_refresh')
            ->assertJsonMissingPath('refresh_token');
        $rotated = $refresh->getCookie('app_refresh', decrypt: false);
        self::assertNotSame($cookie->getValue(), $rotated->getValue());
        self::assertSame($this->clock->current->getTimestamp() + 45, $rotated->getExpiresTime());

        $logout = $this->withUnencryptedCookie('app_refresh', $rotated->getValue())->postJson('/api/auth/logout')
            ->assertNoContent()
            ->assertCookieExpired('app_refresh');
        $cleared = $logout->getCookie('app_refresh', decrypt: false);
        self::assertSame($rotated->getPath(), $cleared->getPath());
        self::assertSame($rotated->getDomain(), $cleared->getDomain());
        $this->postJson('/api/auth/refresh')->assertUnauthorized();
    }

    public function testPackageCookieEndpointsRejectMissingAndUntrustedOrigins(): void
    {
        foreach (['login', 'refresh', 'logout'] as $action) {
            $this->postJson('/api/auth/'.$action)->assertForbidden();
            $this->postJson('/api/auth/'.$action, headers: ['Origin' => 'https://other.example.test'])
                ->assertForbidden();
        }

        config()->set('jwt-auth.refresh.cookie.allowed_origins', ['https://client.example.test:8443']);
        $issued = app(TokenManager::class)->issue($this->user());
        $this->withCredentials()->withUnencryptedCookie('jwt_refresh', $issued->refreshToken->value);
        $this->postJson('/api/auth/refresh', headers: ['Origin' => 'https://client.example.test'])->assertForbidden();
        $this->postJson('/api/auth/refresh', headers: ['Origin' => 'https://client.example.test:8443'])
            ->assertOk()
            ->assertPlainCookie('jwt_refresh');
    }

    #[TestWith(['jwt-auth.refresh.transport', 'invalid'], 'invalid transport')]
    #[TestWith(['jwt-auth.refresh.cookie.domain', 'bad;example.test'], 'invalid cookie domain')]
    public function testRefreshCookieConfigurationFailuresReturnAJsonServerError(string $key, string $value): void
    {
        config()->set($key, $value);
        $user = $this->user();
        Exceptions::fake();

        $this->postJson('/api/auth/login', ['email' => $user->email, 'password' => 'test-password'], [
            'Origin' => 'https://api.example.test',
        ])->assertInternalServerError()
            ->assertExactJson(['message' => 'Server Error'])
            ->assertCookieMissing('jwt_refresh');

        Exceptions::assertReported(InvalidConfiguration::class);
    }
}
