<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Token\Access;

use A3Naumov\JwtAuth\Laravel\Exception\Token\KeyPairGenerationFailed;

final readonly class RsaKeyPairGenerator
{
    /**
     * @throws KeyPairGenerationFailed
     */
    public function generate(string $privatePath, string $publicPath, #[\SensitiveParameter] string $passphrase): void
    {
        if ($privatePath === $publicPath) {
            throw new KeyPairGenerationFailed('The JWT private and public keys require distinct paths.');
        }

        foreach ([$privatePath, $publicPath] as $path) {
            if (str_contains($path, '://') || str_contains($path, "\0")) {
                throw new KeyPairGenerationFailed('JWT keys must be stored in local files.');
            }

            if (file_exists($path) || is_link($path)) {
                throw new KeyPairGenerationFailed(sprintf('The JWT key path already exists: %s', $path));
            }
        }

        $key = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => 2048,
        ]);
        $privateKey = '';

        if (false === $key || !openssl_pkey_export($key, $privateKey, '' === $passphrase ? null : $passphrase)
            || !is_string($privateKey) || '' === $privateKey) {
            throw new KeyPairGenerationFailed('Could not generate the JWT private key.');
        }

        $details = openssl_pkey_get_details($key);

        if (false === $details || !is_string($details['key'] ?? null) || '' === $details['key']) {
            throw new KeyPairGenerationFailed('Could not derive the JWT public key.');
        }

        $originalUmask = umask(0077);

        try {
            $this->writeFile($privatePath, $privateKey);

            try {
                $this->writeFile($publicPath, $details['key']);
            } catch (KeyPairGenerationFailed $exception) {
                $this->removeIncompleteFile($privatePath, $exception);

                throw $exception;
            }
        } finally {
            umask($originalUmask);
        }
    }

    /**
     * @throws KeyPairGenerationFailed
     */
    private function writeFile(string $path, #[\SensitiveParameter] string $contents): void
    {
        $directory = dirname($path);

        if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new KeyPairGenerationFailed(sprintf('Could not create the JWT key directory: %s', $directory));
        }

        $file = @fopen($path, 'xb');

        if (false === $file) {
            throw new KeyPairGenerationFailed(sprintf('Could not create the JWT key file: %s', $path));
        }

        try {
            $written = @fwrite($file, $contents) === strlen($contents) && @fflush($file);
        } finally {
            fclose($file);
        }

        if (!$written) {
            $exception = new KeyPairGenerationFailed(sprintf('Could not write the JWT key file: %s', $path));
            $this->removeIncompleteFile($path, $exception);

            throw $exception;
        }
    }

    /**
     * @throws KeyPairGenerationFailed
     */
    private function removeIncompleteFile(string $path, KeyPairGenerationFailed $previous): void
    {
        if (!@unlink($path)) {
            throw new KeyPairGenerationFailed(sprintf('Could not remove the incomplete JWT key file: %s', $path), previous: $previous);
        }
    }
}
