<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Repository;

use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;

interface RefreshSessionRepository
{
    /**
     * Delete sessions expiring at or before the cutoff and return the number removed.
     *
     * @throws RefreshSessionOperationFailed
     */
    public function deleteExpired(\DateTimeImmutable $cutoff): int;
}
