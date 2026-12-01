<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Repository;

use A3Naumov\JwtAuth\Laravel\Exception\Config\InvalidConfiguration;
use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;
use A3Naumov\JwtAuth\Laravel\Exception\Token\TokenIssuanceFailed;

interface TransactionalRefreshSessionRepository
{
    /**
     * Run the operation with access to a single transaction.
     * Commit normal returns, including null, and roll back if the operation throws.
     *
     * @template T
     *
     * @param \Closure(RefreshSessionTransaction): T $operation
     *
     * @return T
     *
     * @throws InvalidConfiguration
     * @throws RefreshSessionOperationFailed
     * @throws TokenIssuanceFailed
     */
    public function transaction(\Closure $operation): mixed;
}
