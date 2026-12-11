<?php

declare(strict_types=1);

namespace Radiance\Sdk\Hub;

use Radiance\Sdk\Http\CurlTransport;
use Radiance\Sdk\Http\Transport;
use Radiance\Sdk\Http\TransportException;

/**
 * Pushes events to one app on Radiance Hub: POST <hub>/<app>/push, body {"shops": {"<key>": [{id, person, type, payload}]}},
 * headers X-Live-Time and X-Live-Signature = hex HMAC-SHA256 of "<time>.<body>" with the app secret. The hub drops an id
 * at or below the newest it has for that key, so sending a row twice shows it once.
 *
 *     $hub = new Pusher('https://hub.radianceph.com', 'pos', $secret);
 *     $hub->push(['demo' => [Pusher::event(1234, 17, 'notice', ['text' => 'Hello'])]]);
 */
final class Pusher
{
    private readonly string $url;

    private Transport $http;

    public function __construct(string $hub, string $app, private readonly string $secret, ?Transport $transport = null)
    {
        $hub = rtrim(trim($hub), '/');
        $local = preg_match('#^http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$#', $hub) === 1;
        if (!str_starts_with($hub, 'https://') && !$local) {
            throw new \InvalidArgumentException('The hub must be https:// (the events are in the body).');
        }
        if (!Ticket::validKey($app)) {
            throw new \InvalidArgumentException('Bad app id.');
        }
        if (strlen($secret) < Ticket::MIN_SECRET) {
            throw new \InvalidArgumentException('The app secret must be at least 32 characters.');
        }
        $this->url = "{$hub}/{$app}/push";
        $this->http = $transport ?? CurlTransport::orStreams();
    }

    /** @return array{id: int, person: int, type: string, payload: mixed} */
    public static function event(int $id, int $person, string $type, mixed $payload = null): array
    {
        // an empty payload stays {} on the way (an empty PHP array would become [])
        return ['id' => $id, 'person' => $person, 'type' => $type, 'payload' => $payload === null || $payload === [] ? new \stdClass() : $payload];
    }

    /** @param array<string, list<array<string, mixed>>> $batch key => events */
    public static function body(array $batch): string
    {
        foreach (array_keys($batch) as $key) {
            if (!Ticket::validKey((string) $key)) {
                throw new \InvalidArgumentException("Bad key {$key}.");
            }
        }

        return (string) json_encode(['shops' => (object) $batch], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    }

    /** @return array{X-Live-Time: string, X-Live-Signature: string} */
    public static function sign(string $body, string $secret, ?int $now = null): array
    {
        $time = (string) ($now ?? time());

        return ['X-Live-Time' => $time, 'X-Live-Signature' => hash_hmac('sha256', $time . '.' . $body, $secret)];
    }

    /** Checks a push the way the hub does */
    public static function verify(string $time, string $signature, string $body, string $secret, ?int $now = null): bool
    {
        if (!preg_match('/^\d{1,12}$/', $time) || abs(($now ?? time()) - (int) $time) > 120) {
            return false;
        }

        return hash_equals(hash_hmac('sha256', $time . '.' . $body, $secret), $signature);
    }

    /**
     * @param array<string, list<array<string, mixed>>> $batch key => events
     * @return array<mixed> the hub's answer
     */
    public function push(array $batch): array
    {
        $body = self::body($batch);
        try {
            $r = $this->http->send('POST', $this->url, ['Content-Type' => 'application/json'] + self::sign($body, $this->secret), $body, 10.0);
        } catch (TransportException $e) {
            throw new \RuntimeException('The hub could not be reached: ' . $e->getMessage(), 0, $e);
        }
        if (!$r->ok()) {
            throw new \RuntimeException('The hub refused the push: HTTP ' . $r->status);
        }

        return $r->json() ?? [];
    }
}
