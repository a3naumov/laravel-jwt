<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Feature\Console;

use A3Naumov\JwtAuth\Laravel\Enum\SigningAlgorithm;
use A3Naumov\JwtAuth\Laravel\Tests\Support\HttpTestCase;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Foundation\Application;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use PHPUnit\Framework\Attributes\Medium;

#[Medium]
final class GenerateKeyPairTest extends HttpTestCase
{
    protected const bool USE_HS256 = false;

    private string $storageDirectory;

    protected function setUp(): void
    {
        $this->storageDirectory = sys_get_temp_dir().'/jwt-keypair-'.bin2hex(random_bytes(8));

        parent::setUp();
    }

    protected function tearDown(): void
    {
        try {
            parent::tearDown();
        } finally {
            new Filesystem()->deleteDirectory($this->storageDirectory);
        }
    }

    protected function resolveApplication(): Application
    {
        $app = parent::resolveApplication();
        $app->useStoragePath($this->storageDirectory);

        return $app;
    }

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('jwt-auth.routes.login.enabled', true);
    }

    public function testGeneratesDefaultKeysAndUsesThemForAuthentication(): void
    {
        $privatePath = storage_path('app/private/jwt/private.pem');
        $publicPath = storage_path('app/private/jwt/public.pem');

        self::assertSame(SigningAlgorithm::RS256->value, config('jwt-auth.access.algorithm'));
        $this->artisan('jwt-auth:generate-keypair')
            ->expectsOutput('Private key: '.$privatePath)
            ->expectsOutput('Public key: '.$publicPath)
            ->assertSuccessful();

        self::assertFileExists($privatePath);
        self::assertFileExists($publicPath);

        if ('Windows' !== PHP_OS_FAMILY) {
            self::assertSame(0600, fileperms($privatePath) & 0777);
        }

        $privateKey = openssl_pkey_get_private('file://'.$privatePath);
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $privateKey);
        self::assertSame(2048, openssl_pkey_get_details($privateKey)['bits']);

        $user = $this->user();
        $response = $this->postJson('/api/auth/login', [
            'email' => $user->email,
            'password' => 'test-password',
        ])->assertOk();
        $jwt = $response->json('access_token');
        self::assertIsString($jwt);
        self::assertSame('RS256', new Parser(new JoseEncoder())->parse($jwt)->headers()->get('alg'));

        $this->getJson('/protected', ['Authorization' => 'Bearer '.$jwt])->assertOk()->assertJsonPath('id', $user->id);
    }

    public function testGeneratesEncryptedKeysAtConfiguredPathsAndPreservesThem(): void
    {
        $privatePath = $this->storageDirectory.'/private/signing.pem';
        $publicPath = $this->storageDirectory.'/public/verification.pem';
        $passphrase = 'fixture-passphrase';
        config()->set([
            'jwt-auth.access.private_key' => $privatePath,
            'jwt-auth.access.public_key' => $publicPath,
            'jwt-auth.access.passphrase' => $passphrase,
        ]);

        $this->artisan('jwt-auth:generate-keypair')->assertSuccessful();
        $privatePem = file_get_contents($privatePath);
        $publicPem = file_get_contents($publicPath);
        self::assertIsString($privatePem);
        self::assertIsString($publicPem);
        self::assertFalse(openssl_pkey_get_private($privatePem, 'incorrect'));
        $privateKey = openssl_pkey_get_private($privatePem, $passphrase);
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $privateKey);
        self::assertSame($publicPem, openssl_pkey_get_details($privateKey)['key']);

        $this->artisan('jwt-auth:generate-keypair')->assertFailed();
        self::assertSame($privatePem, file_get_contents($privatePath));
        self::assertSame($publicPem, file_get_contents($publicPath));
    }

    public function testPreservesAnExistingPublicKeyWithoutWritingAPrivateKey(): void
    {
        mkdir($this->storageDirectory, 0700, true);
        $privatePath = $this->storageDirectory.'/private.pem';
        $publicPath = $this->storageDirectory.'/public.pem';
        file_put_contents($publicPath, 'existing public key');
        config()->set([
            'jwt-auth.access.private_key' => $privatePath,
            'jwt-auth.access.public_key' => $publicPath,
        ]);

        $this->artisan('jwt-auth:generate-keypair')->assertFailed();
        self::assertSame('existing public key', file_get_contents($publicPath));
        self::assertFileDoesNotExist($privatePath);
    }

    public function testRemovesThePrivateKeyWhenThePublicKeyCannotBeWritten(): void
    {
        mkdir($this->storageDirectory, 0700, true);
        $privatePath = $this->storageDirectory.'/private.pem';
        $blockedDirectory = $this->storageDirectory.'/not-a-directory';
        file_put_contents($blockedDirectory, 'existing file');
        config()->set([
            'jwt-auth.access.private_key' => $privatePath,
            'jwt-auth.access.public_key' => $blockedDirectory.'/public.pem',
        ]);

        $this->artisan('jwt-auth:generate-keypair')->assertFailed();
        self::assertFileDoesNotExist($privatePath);
        self::assertSame('existing file', file_get_contents($blockedDirectory));
    }
}
