<?php

declare(strict_types=1);

namespace Radiance\Sdk\Tests;

use Radiance\Sdk\Http\Response;
use Radiance\Sdk\Http\Transport;
use Radiance\Sdk\Http\TransportException;

/** Answers from a list, in order, and records every request. */
final class FakeTransport implements Transport
{
    /** @var list<array{method: string, url: string, headers: array<string, string>, body: ?string}> */
    public array $sent = [];

    /** @param list<Response|\Closure(string, string, array<string, string>, ?string): Response|null> $answers null = no answer */
    public function __construct(private array $answers)
    {
    }

    public function send(string $method, string $url, array $headers = [], ?string $body = null, float $timeout = 10.0): Response
    {
        $this->sent[] = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => $body];
        $next = array_shift($this->answers);
        if ($next === null) {
            throw new TransportException('down');
        }

        return $next instanceof \Closure ? $next($method, $url, $headers, $body) : $next;
    }

    public static function json(int $status, mixed $data, array $headers = []): Response
    {
        return new Response($status, (string) json_encode($data, JSON_UNESCAPED_SLASHES), $headers);
    }
}
