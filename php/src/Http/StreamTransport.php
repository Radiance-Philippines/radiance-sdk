<?php

declare(strict_types=1);

namespace Radiance\Sdk\Http;

/**
 * PHP's own HTTP streams, for hosts without the cURL extension: TLS checked, no redirects followed.
 */
final class StreamTransport implements Transport
{
    public function send(string $method, string $url, array $headers = [], ?string $body = null, float $timeout = 10.0): Response
    {
        if (preg_match('#^https?://#i', $url) !== 1) {
            throw new TransportException('only http and https');
        }
        $lines = [];
        foreach (CurlTransport::headerLines($headers) as $line) {
            $lines[] = $line;
        }
        $ctx = stream_context_create([
            'http' => [
                'method' => strtoupper($method),
                'header' => implode("\r\n", $lines),
                'content' => $body ?? '',
                'timeout' => $timeout,
                'ignore_errors' => true,
                'follow_location' => 0,
                'max_redirects' => 0,
                'protocol_version' => 1.1,
            ],
            'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
        ]);
        $http_response_header = [];
        $out = @file_get_contents($url, false, $ctx);
        if ($out === false || $http_response_header === []) {
            throw new TransportException('no answer');
        }
        $status = 0;
        $got = [];
        foreach ($http_response_header as $line) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m) === 1) {
                $status = (int) $m[1];
                $got = [];
                continue;
            }
            $parts = explode(':', $line, 2);
            if (count($parts) === 2) {
                $got[strtolower(trim($parts[0]))] = trim($parts[1]);
            }
        }

        return new Response($status, $out, $got);
    }
}
