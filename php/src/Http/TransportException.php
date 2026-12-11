<?php

declare(strict_types=1);

namespace Radiance\Sdk\Http;

/** Nothing came back: no connection, DNS, TLS or a timeout. */
final class TransportException extends \RuntimeException
{
}
