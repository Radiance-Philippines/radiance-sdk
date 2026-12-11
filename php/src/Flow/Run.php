<?php

declare(strict_types=1);

namespace Radiance\Sdk\Flow;

/**
 * The app side of Flow's signed POST /_flow/run (an HTTPS runner, PROTOCOL.md §2).
 *
 *     $run = Run::fromGlobals($secret, new LeaseBook(__DIR__ . '/../run/flow-leases.json'));   // 401 and exit if refused
 *     if (!in_array($run->name(), ['shop.snapshot'], true)) { Run::refuse(404, 'unknown job'); }
 *     ignore_user_abort(true);
 *     Run::start();
 *     Run::line(Run::log('snapshot shop ' . $run->param('shop')));
 *     Run::line(Run::result(true, outputs: ['rows' => 12]));
 *
 * Before running anything: accept calls only from Flow's addresses (your web server), check the time and signature
 * (verify), use each lease once (LeaseBook), run only names on your allow-list (else 404), take your per-job lock
 * (held: 409, Flow retries), and keep going if the connection drops, then report with Client::complete().
 */
final class Run
{
    public const MAX_SKEW = 120;

    /** @param array<string, mixed> $body */
    private function __construct(public readonly array $body)
    {
    }

    /** The string Flow signs: "POST\n<path>\n<time>\n<hex SHA-256 of the raw body>" */
    public static function stringToSign(string $path, string $time, string $body): string
    {
        return "POST\n{$path}\n{$time}\n" . hash('sha256', $body);
    }

    /** The X-Flow-Signature value Flow sends (for tests) */
    public static function sign(string $secret, string $path, string $time, string $body): string
    {
        return 'sha256=' . hash_hmac('sha256', self::stringToSign($path, $time, $body), $secret);
    }

    /**
     * Checks the time (±120 s) and the signature over the path actually called. Returns null when it passes, else why.
     */
    public static function verify(string $secret, string $path, ?string $time, ?string $signature, string $body, ?int $now = null): ?string
    {
        $now ??= time();
        if ($time === null || !preg_match('/^\d{1,12}$/', trim($time)) || abs($now - (int) $time) > self::MAX_SKEW) {
            return 'time';
        }
        if ($signature === null || !hash_equals(self::sign($secret, $path, trim($time), $body), trim($signature))) {
            return 'signature';
        }

        return null;
    }

    /** Parses a verified body; null when it is not a run request */
    public static function parse(string $body): ?self
    {
        $data = json_decode($body, true);
        if (!is_array($data) || !is_string($data['job']['id'] ?? null) || $data['job']['id'] === '' || !is_string($data['lease'] ?? null) || $data['lease'] === '') {
            return null;
        }

        return new self($data);
    }

    /**
     * Reads the current request (php://input, the X-Flow-* headers, the path) and refuses it with 401 when the time,
     * the signature, the body or the lease is wrong.
     */
    public static function fromGlobals(string $secret, ?LeaseBook $leases = null): self
    {
        $body = (string) file_get_contents('php://input');
        $path = (string) parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
        $why = self::verify($secret, $path, $_SERVER['HTTP_X_FLOW_TIME'] ?? null, $_SERVER['HTTP_X_FLOW_SIGNATURE'] ?? null, $body);
        $run = $why === null ? self::parse($body) : null;
        if ($run === null) {
            self::refuse(401, $why ?? 'body');
        }
        if ($leases !== null && !$leases->take($run->lease())) {
            self::refuse(401, 'lease already used');
        }

        return $run;
    }

    /** Ends the request with a status Flow understands: 401/404 fail with no retry, 409 and 5xx are retried */
    public static function refuse(int $status, string $why): never
    {
        http_response_code($status);
        header('Content-Type: text/plain');
        echo $why, "\n";
        exit;
    }

    public function jobId(): string
    {
        return (string) $this->body['job']['id'];
    }

    public function lease(): string
    {
        return (string) $this->body['lease'];
    }

    public function attempt(): int
    {
        return (int) ($this->body['attempt'] ?? 0);
    }

    /** The handler name. Run it only if it is on your allow-list. */
    public function name(): string
    {
        return (string) ($this->body['job']['spec']['name'] ?? '');
    }

    public function param(string $key): ?string
    {
        $v = $this->body['job']['spec']['params'][$key] ?? null;

        return is_scalar($v) ? (string) $v : null;
    }

    /** The payload decoded from base64 ('' when none) */
    public function payload(): string
    {
        $p = $this->body['job']['spec']['payload'] ?? '';

        return is_string($p) ? (string) base64_decode($p, true) : '';
    }

    public function payloadJson(): mixed
    {
        return json_decode($this->payload(), true);
    }

    /** The previous attempt's checkpoint, decoded */
    public function checkpoint(): ?string
    {
        $c = $this->body['job']['checkpoint'] ?? null;

        return is_string($c) && $c !== '' ? (string) base64_decode($c, true) : null;
    }

    // ---- the answer: HTTP 200, NDJSON, flushed as it goes; "result" last ----

    public static function start(): void
    {
        http_response_code(200);
        header('Content-Type: application/x-ndjson');
        header('X-Accel-Buffering: no');
        while (ob_get_level() > 0) {
            ob_end_flush();
        }
    }

    /** Writes one NDJSON line and flushes it */
    public static function line(string $line): void
    {
        echo $line;
        flush();
    }

    public static function log(string $message): string
    {
        return self::encode(['type' => 'log', 'data' => $message]);
    }

    public static function heartbeat(): string
    {
        return self::encode(['type' => 'heartbeat']);
    }

    /** A checkpoint (≤ 64 KB) a retry gets back */
    public static function checkpointLine(string $bytes): string
    {
        return self::encode(['type' => 'checkpoint', 'data' => base64_encode($bytes)]);
    }

    /** @param array<string, scalar> $outputs */
    public static function output(array $outputs): string
    {
        return self::encode(['type' => 'output', 'outputs' => array_map('strval', $outputs)]);
    }

    /** @param array<string, scalar> $outputs */
    public static function result(bool $ok, ?string $error = null, array $outputs = [], bool $noRetry = false): string
    {
        $line = ['type' => 'result', 'ok' => $ok];
        if ($error !== null && $error !== '') {
            $line['error'] = $error;
        }
        if ($outputs !== []) {
            $line['outputs'] = array_map('strval', $outputs);
        }
        if ($noRetry) {
            $line['no_retry'] = true;
        }

        return self::encode($line);
    }

    /** @param array<string, mixed> $line */
    private static function encode(array $line): string
    {
        return json_encode($line, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
    }
}
