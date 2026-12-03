<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Console\Command;

use A3Naumov\JwtAuth\Laravel\Config\AccessConfig;
use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Token\KeyPairGenerationFailed;
use A3Naumov\JwtAuth\Laravel\Token\Access\RsaKeyPairGenerator;
use Illuminate\Console\Command;

final class GenerateKeyPair extends Command
{
    protected $signature = 'jwt-auth:generate-keypair';

    protected $description = 'Generate the RSA key pair for JWT signing and verification';

    public function handle(AccessConfig $config, RsaKeyPairGenerator $generator): int
    {
        try {
            $privatePath = $config->privateKeyPath(mustExist: false);
            $publicPath = $config->publicKeyPath(mustExist: false);
            $generator->generate($privatePath, $publicPath, $config->passphrase());

            $this->info(sprintf('Private key: %s', $privatePath));
            $this->info(sprintf('Public key: %s', $publicPath));

            return self::SUCCESS;
        } catch (InvalidConfiguration|KeyPairGenerationFailed $exception) {
            $this->error($exception->getMessage());

            return self::FAILURE;
        } catch (\Throwable $exception) {
            rescue(static function () use ($exception): void {
                report($exception);
            }, report: false);
            $this->error('Could not generate the JWT keys.');

            return self::FAILURE;
        }
    }
}
