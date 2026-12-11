<?php

declare(strict_types=1);

namespace Radiance\Sdk\Flow;

/**
 * A Connect error from Flow. `code` is unauthenticated, permission_denied, invalid_argument, failed_precondition,
 * not_found, already_exists, resource_exhausted, unavailable (also when Flow could not be reached) or internal.
 */
final class FlowException extends \RuntimeException
{
    /** @param bool $fromFlow the code came from Flow's own error body (false: the SDK chose it from the HTTP status or a dropped line) */
    public function __construct(public readonly string $flowCode, string $message, public readonly int $status = 0, ?\Throwable $previous = null, public readonly bool $fromFlow = false)
    {
        parent::__construct("flow {$flowCode}: {$message}", $status, $previous);
    }

    public function unavailable(): bool
    {
        return $this->flowCode === 'unavailable';
    }
}
