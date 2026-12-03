<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature\Http;

use A3Naumov\JwtAuth\Laravel\AuthenticatableProvider;
use A3Naumov\JwtAuth\Laravel\Credentials\LoginCredentials;
use A3Naumov\JwtAuth\Laravel\Exception\Auth\UserProviderFailed;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Tests\Support\HttpTestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Hash;
use Orchestra\Testbench\Attributes\DefineEnvironment;
use PHPUnit\Framework\Attributes\Medium;

#[Medium]
final class LoginTest extends HttpTestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('jwt-auth.routes.login.enabled', true);
    }

    public function testAUserCanLogInAndUseTheTokenOnAProtectedRoute(): void
    {
        $user = $this->user();
        $response = $this->postJson('/api/auth/login', [
            'email' => $user->email,
            'password' => 'test-password',
        ])->assertOk()
            ->assertJsonPath('token_type', 'Bearer')
            ->assertJsonPath('expires_in', 900)
            ->assertJsonMissingPath('refresh_token');

        self::assertStringContainsString('no-store', $response->headers->get('Cache-Control'));
        $this->getJson('/protected', ['Authorization' => 'Bearer '.$response->json('access_token')])
            ->assertOk()
            ->assertJsonPath('id', $user->id);
    }

    public function testInvalidCredentialsAndInvalidInputHaveDistinctStatuses(): void
    {
        $user = $this->user();
        $this->postJson('/api/auth/login', ['email' => $user->email, 'password' => 'incorrect'])
            ->assertUnauthorized();
        $this->postJson('/api/auth/login', ['email' => 'missing@example.test', 'password' => 'incorrect'])
            ->assertUnauthorized()
            ->assertExactJson(['message' => 'Invalid credentials.']);
        $this->postJson('/api/auth/login', ['email' => ['not a string']])
            ->assertUnprocessable()
            ->assertJsonValidationErrors(['email', 'password']);
    }

    public function testLoginRejectsFormDataWithAJsonValidationResponse(): void
    {
        $this->withoutExceptionHandling();

        $this->post('/api/auth/login', ['email' => 'user@example.test', 'password' => 'test-password'])
            ->assertUnprocessable()
            ->assertJsonPath('message', 'Invalid login payload.')
            ->assertJsonValidationErrors(['email', 'password']);
    }

    public function testLoginHandlesConfigurationErrorsDuringGuardResolution(): void
    {
        config()->set('jwt-auth.guard', 'missing-guard');
        $this->withoutExceptionHandling();
        Exceptions::fake();

        $this->postJson('/api/auth/login', ['email' => 'user@example.test', 'password' => 'test-password'])
            ->assertInternalServerError()
            ->assertExactJson(['message' => 'Server Error']);

        Exceptions::assertReported(InvalidConfiguration::class);
    }

    public function testLoginHandlesInvalidSigningConfigurationAndCanRetry(): void
    {
        $user = $this->user();
        $credentials = ['email' => $user->email, 'password' => 'test-password'];
        $secret = config('jwt-auth.access.secret');
        config()->set('jwt-auth.access.secret', 'invalid-secret');
        $this->withoutExceptionHandling();
        Exceptions::fake();

        $this->postJson('/api/auth/login', $credentials)
            ->assertInternalServerError()
            ->assertExactJson(['message' => 'Server Error']);
        Exceptions::assertReported(InvalidConfiguration::class);

        config()->set('jwt-auth.access.secret', $secret);
        $this->postJson('/api/auth/login', $credentials)->assertOk();
    }

    public function testLoginMapsCredentialsAndReportsProviderFailures(): void
    {
        config()->set([
            'jwt-auth.credentials.identifier_field' => 'login',
            'jwt-auth.credentials.identifier_key' => 'username',
            'jwt-auth.credentials.password_field' => 'secret',
        ]);
        $failure = new \RuntimeException('Credential storage unavailable.');
        $provider = $this->createMock(AuthenticatableProvider::class);
        $provider->expects(self::once())->method('verifyCredentials')
            ->with(new LoginCredentials('username', 'customer', ' password with spaces '), true)
            ->willThrowException($failure);
        $this->app->instance(AuthenticatableProvider::class, $provider);
        Exceptions::fake();

        $this->postJson('/api/auth/login', ['login' => 'customer', 'secret' => ' password with spaces '])
            ->assertInternalServerError()
            ->assertExactJson(['message' => 'Server Error']);
        Exceptions::assertReported(static fn (UserProviderFailed $reported): bool => $reported->getPrevious() === $failure);
    }

    #[DefineEnvironment('configureLogin')]
    public function testTheRouteCredentialsAndResponseFieldsCanBeOverridden(): void
    {
        $user = $this->user();
        DB::table('users')->where('id', $user->id)->update(['password' => Hash::make(' password with spaces ')]);

        self::assertSame('/custom-login', route('custom.login', absolute: false));
        $this->postJson('/api/auth/login')->assertNotFound();
        $this->postJson('/custom-login', ['login' => $user->email, 'secret' => ' password with spaces '])
            ->assertOk()
            ->assertJsonStructure(['token', 'token_type', 'expires_in'])
            ->assertJsonMissingPath('access_token');

        $this->postJson('/custom-login')->assertTooManyRequests();
    }

    protected function configureLogin($app): void
    {
        $app['config']->set([
            'jwt-auth.routes.login.path' => '/custom-login',
            'jwt-auth.routes.login.name' => 'custom.login',
            'jwt-auth.routes.login.middleware' => ['api', 'throttle:1,1'],
            'jwt-auth.credentials.identifier_field' => 'login',
            'jwt-auth.credentials.password_field' => 'secret',
            'jwt-auth.response.access_token' => 'token',
        ]);
    }
}
