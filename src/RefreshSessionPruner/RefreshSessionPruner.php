<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\RefreshSessionPruner;

use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;

interface RefreshSessionPruner
{
    /**
     * Remove expired refresh sessions and return the number removed.
     *
     * @throws RefreshSessionOperationFailed
     */
    public function prune(): int;
}
