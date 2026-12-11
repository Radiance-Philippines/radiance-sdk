<?php

declare(strict_types=1);

namespace Radiance\Sdk\Board;

/**
 * An error from the Board: 401 (token), 403 (read-only token or no right), 404, 422 ($errors has the fields), 429
 * ($retryAfter seconds), or 0 when the Board could not be reached.
 */
final class BoardException extends \RuntimeException
{
    /** @param array<string, mixed>|null $errors */
    public function __construct(string $message, public readonly int $status = 0, public readonly ?array $errors = null, public readonly ?int $retryAfter = null, ?\Throwable $previous = null)
    {
        parent::__construct($message, $status, $previous);
    }
}
