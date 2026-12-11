<?php

declare(strict_types=1);

namespace Radiance\Sdk\Http;

/**
 * Plain cURL: TLS checked, no redirects followed, HTTPS and HTTP only. Works on shared hosting (Hostinger) with no
 * Composer dependency.
 */
final class CurlTransport implements Transport
{
    /** cURL when the host has it, else PHP's own streams */
    public static function orStreams(): Transport
    {
        return function_exists('curl_init') ? new self() : new StreamTransport();
    }

    /**
     * "Name: value" lines, refusing a name outside the RFC 9110 token set and a value with CR, LF or NUL (a token,
     * actor or other value with a line break would add headers of its own)
     *
     * @param array<string, string> $headers
     * @return list<string>
     */
    public static function headerLines(array $headers): array
    {
        $lines = [];
        foreach ($headers as $name => $value) {
            if (preg_match('/^[!#$%&\'*+.^_`|~0-9A-Za-z-]+$/', (string) $name) !== 1 || preg_match('/[\r\n\0]/', (string) $value) === 1) {
                throw new \InvalidArgumentException("Header {$name} has a character it cannot carry.");
            }
            $lines[] = $name . ': ' . $value;
        }

        return $lines;
    }

    public function send(string $method, string $url, array $headers = [], ?string $body = null, float $timeout = 10.0): Response
    {
        $lines = self::headerLines($headers);
        $ch = curl_init($url);
        if ($ch === false) {
            throw new TransportException('cURL could not start');
        }
        $got = [];
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => strtoupper($method),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_TIMEOUT_MS => (int) round($timeout * 1000),
            CURLOPT_CONNECTTIMEOUT_MS => (int) round(min(3.0, $timeout) * 1000),
            CURLOPT_HTTPHEADER => $lines,
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$got): int {
                $parts = explode(':', $line, 2);
                if (count($parts) === 2) {
                    $got[strtolower(trim($parts[0]))] = trim($parts[1]);
                }

                return strlen($line);
            },
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $out = curl_exec($ch);
        if ($out === false) {
            $error = curl_error($ch);
            throw new TransportException($error !== '' ? $error : 'no answer');
        }
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);

        return new Response($status, (string) $out, $got);
    }
}
