<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\RefreshSessionPruner;

use A3Naumov\JwtAuth\Laravel\Exception\Refresh\RefreshSessionOperationFailed;
use A3Naumov\JwtAuth\Laravel\Repository\RefreshSessionRepository;
use Psr\Clock\ClockInterface;

final readonly class DefaultRefreshSessionPruner implements RefreshSessionPruner
{
    public function __construct(
        private RefreshSessionRepository $sessions,
        private ClockInterface $clock,
    ) {
    }

    public function prune(): int
    {
        try {
            return $this->sessions->deleteExpired(cutoff: $this->clock->now());
        }
        catch (RefreshSessionOperationFailed $exception) {
            throw $exception;
        }
        catch (\Throwable $exception) {
            throw new RefreshSessionOperationFailed('Could not prune expired JWT refresh sessions.', previous: $exception);
        }
    }
}
