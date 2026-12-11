<?php

declare(strict_types=1);

namespace Radiance\Sdk\Flow;

use Radiance\Sdk\Http\CurlTransport;
use Radiance\Sdk\Http\Transport;
use Radiance\Sdk\Http\TransportException;

/**
 * Radiance Flow over Connect JSON (radiance-flow docs/PROTOCOL.md §1) for any PHP app, no framework:
 * POST {url}/radiance.flow.v1.<Service>/<Method> with the app token as Bearer and proto3 JSON (lowerCamelCase; bytes
 * are base64; int64 may come back as strings). Laravel apps can keep using radiance/flow-laravel (the queue driver).
 *
 *     $flow = new Client('https://live.radianceph.com:8443', getenv('FLOW_TOKEN'));
 *     $flow->dispatch(['name' => 'shop.snapshot', 'queue' => 'posv3', 'payload' => Client::payload(['shop' => 'demo'])],
 *         requestId: 'snap-demo-2026-12-12');
 */
final class Client
{
    private readonly string $url;

    private Transport $http;

    public function __construct(string $url, private readonly string $token, private readonly float $timeout = 5.0, ?Transport $transport = null)
    {
        $this->url = rtrim(trim($url), '/');
        if (!preg_match('#^https?://#', $this->url) || $token === '') {
            throw new \InvalidArgumentException('A Flow URL and an app token are required.');
        }
        $this->http = $transport ?? CurlTransport::orStreams();
    }

    /** A payload for a JobSpec: JSON, then base64 */
    public static function payload(mixed $data): string
    {
        return base64_encode(json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE));
    }

    /**
     * Any unary call: call('Jobs/Get', ['id' => $id]). $actor is the person behind an Admin call (Flow's audit log).
     *
     * @param array<string, mixed> $body
     * @return array<string, mixed>
     */
    public function call(string $method, array $body = [], ?string $actor = null): array
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->token,
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
            'Connect-Protocol-Version' => '1',
        ];
        if ($actor !== null && $actor !== '') {
            $headers['x-flow-actor'] = $actor;
        }
        // an empty message is {} (json_encode([]) would send [])
        $json = $body === [] ? '{}' : json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        try {
            $r = $this->http->send('POST', $this->url . '/radiance.flow.v1.' . $method, $headers, $json, $this->timeout);
        } catch (TransportException $e) {
            throw new FlowException('unavailable', $e->getMessage(), 0, $e);
        }
        $data = $r->json() ?? [];
        if (!$r->ok()) {
            $code = $data['code'] ?? null;
            if (is_string($code) && $code !== '') {
                throw new FlowException($code, is_string($data['message'] ?? null) ? $data['message'] : '', $r->status, null, true);
            }
            throw new FlowException($r->status >= 500 ? 'unavailable' : 'internal', 'HTTP ' . $r->status, $r->status);
        }

        return $data;
    }

    /**
     * Dispatch a job. $spec is a JobSpec: name, queue, payload (base64), params, tags, runAt, maxAttempts, backoffS,
     * timeoutS, uniqueKey, coalesce. The same $requestId is safe to repeat for 24 h.
     *
     * @param array<string, mixed> $spec
     * @return array<string, mixed> {job, deduplicated}
     */
    public function dispatch(array $spec, ?string $requestId = null): array
    {
        $body = ['spec' => self::cleanSpec($spec)];
        if ($requestId !== null && $requestId !== '') {
            $body['requestId'] = $requestId;
        }

        return $this->call('Jobs/Dispatch', $body);
    }

    /**
     * A batch: $jobs run, then $then when all completed, $catch when one failed for good, $finally either way.
     *
     * @param list<array<string, mixed>> $jobs
     * @param array<string, mixed>|null $then
     * @param array<string, mixed>|null $catch
     * @param array<string, mixed>|null $finally
     * @return array<string, mixed>
     */
    public function createBatch(string $name, array $jobs, ?array $then = null, ?array $catch = null, ?array $finally = null, ?string $requestId = null): array
    {
        $body = ['name' => $name, 'jobs' => array_map(self::cleanSpec(...), $jobs)];
        foreach (['then' => $then, 'catch' => $catch, 'finally' => $finally] as $k => $spec) {
            if ($spec !== null) {
                $body[$k] = self::cleanSpec($spec);
            }
        }
        if ($requestId !== null && $requestId !== '') {
            $body['requestId'] = $requestId;
        }

        return $this->call('Jobs/CreateBatch', $body);
    }

    /**
     * Publish events (Events/PublishBatch). Each: topic, key, offset (your rising id, as a string), type, audience,
     * payload (base64).
     *
     * @param list<array<string, mixed>> $events
     * @return int how many Flow took
     */
    public function publish(array $events): int
    {
        return (int) ($this->call('Events/PublishBatch', ['events' => $events])['taken'] ?? 0);
    }

    /**
     * Report a finished job whose run connection dropped (Work/Complete). False = "fenced": a later attempt owns the
     * job, drop this result.
     *
     * @param array<string, scalar> $outputs
     */
    public function complete(string $jobId, string $lease, bool $ok, ?string $error = null, array $outputs = [], bool $noRetry = false): bool
    {
        $body = ['jobId' => $jobId, 'lease' => $lease, 'ok' => $ok];
        if ($error !== null && $error !== '') {
            $body['error'] = $error;
        }
        if ($outputs !== []) {
            $body['outputs'] = array_map('strval', $outputs);
        }
        if ($noRetry) {
            $body['noRetry'] = true;
        }

        return ($this->call('Work/Complete', $body)['accepted'] ?? false) === true;
    }

    /**
     * @param array<string, mixed> $spec
     * @return array<string, mixed>
     */
    private static function cleanSpec(array $spec): array
    {
        foreach (['params', 'tags'] as $k) {
            if (array_key_exists($k, $spec) && $spec[$k] === []) {
                unset($spec[$k]); // a proto3 map must be an object; an empty PHP array encodes as []
            }
        }

        return $spec;
    }
}
