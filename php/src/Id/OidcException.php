<?php

declare(strict_types=1);

namespace Radiance\Sdk\Id;

/**
 * A sign-in that cannot finish. `upstream` is true when Radiance ID could not be reached or answered nonsense (try again
 * later); false when the token, state or callback is not valid (start a new sign-in).
 */
final class OidcException extends \RuntimeException
{
    public function __construct(string $message, public readonly bool $upstream = false, ?\Throwable $previous = null)
    {
        parent::__construct($message, 0, $previous);
    }
}
