<?php

declare(strict_types=1);

namespace A3Naumov\JwtAuth\Laravel\Tests\Support;

use Psr\Clock\ClockInterface;

final class TestClock implements ClockInterface
{
    public function __construct(public \DateTimeImmutable $current)
    {
    }

    public function now(): \DateTimeImmutable
    {
        return $this->current;
    }
}
