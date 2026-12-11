<?php

declare(strict_types=1);

namespace Radiance\Sdk\Http;

/**
 * How the SDK makes an HTTP request. The default is {@see CurlTransport}; tests and frameworks give their own.
 */
interface Transport
{
    /**
     * @param array<string, string> $headers
     * @throws TransportException when nothing came back (no connection, timeout)
     */
    public function send(string $method, string $url, array $headers = [], ?string $body = null, float $timeout = 10.0): Response;
}
