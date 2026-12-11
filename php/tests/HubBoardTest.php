<?php

declare(strict_types=1);

namespace Radiance\Sdk\Tests;

use PHPUnit\Framework\TestCase;
use Radiance\Sdk\Board\BoardException;
use Radiance\Sdk\Board\Client as Board;
use Radiance\Sdk\Hub\Pusher;
use Radiance\Sdk\Hub\Ticket;

final class HubBoardTest extends TestCase
{
    private const SECRET = '0123456789abcdef0123456789abcdef';

    public function testATicketRoundTripsAndAForgedOneDoesNot(): void
    {
        $t = Ticket::sign(self::SECRET, 'demo', 17, 600, 'android', now: 1000);
        self::assertSame(['key' => 'demo', 'person' => 17, 'expires' => 1600, 'platform' => 'android'], Ticket::verify($t, self::SECRET, 1500));
        self::assertNull(Ticket::verify($t, str_repeat('x', 32), 1500));
        self::assertNull(Ticket::verify($t, self::SECRET, 1601), 'expired');
        self::assertNull(Ticket::verify(explode('.', $t)[0] . '.AAAA', self::SECRET, 1500));
    }

    public function testATicketMatchesTheRustCrateAndTheHub(): void
    {
        // same secret, key, person and expiry as crates/radiance-hub: the hub's lib/ticket.mjs reads {"s","p","e"}
        $t = Ticket::sign(self::SECRET, 'demo', 3, 5, now: 0);
        $body = json_decode((string) base64_decode(strtr(explode('.', $t)[0], '-_', '+/')), true);
        self::assertSame(['s' => 'demo', 'p' => 3, 'e' => 5], $body);
    }

    public function testBadTicketsAreRefused(): void
    {
        foreach ([['short', 'demo', 1, null], [self::SECRET, 'Demo!', 1, null], [self::SECRET, 'demo', 0, null], [self::SECRET, 'demo', 1, 'tv']] as [$s, $k, $p, $pl]) {
            try {
                Ticket::sign($s, $k, $p, 600, $pl);
                self::fail("accepted {$k}");
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testAPushIsSignedLikeTheHubChecks(): void
    {
        $body = Pusher::body(['demo' => [Pusher::event(1234, 17, 'notice')]]);
        self::assertSame('{"shops":{"demo":[{"id":1234,"person":17,"type":"notice","payload":{}}]}}', $body);
        $h = Pusher::sign($body, self::SECRET, 1000);
        self::assertTrue(Pusher::verify($h['X-Live-Time'], $h['X-Live-Signature'], $body, self::SECRET, 1100));
        self::assertFalse(Pusher::verify($h['X-Live-Time'], $h['X-Live-Signature'], $body, self::SECRET, 1121));
        self::assertFalse(Pusher::verify($h['X-Live-Time'], $h['X-Live-Signature'], '{}', self::SECRET, 1000));
    }

    public function testAPushGoesToTheAppsRoute(): void
    {
        $http = new FakeTransport([FakeTransport::json(200, ['taken' => 1])]);
        $hub = new Pusher('https://hub.test/', 'pos', self::SECRET, $http);
        self::assertSame(['taken' => 1], $hub->push(['demo' => [Pusher::event(1, 2, 'x', ['a' => 1])]]));
        self::assertSame('https://hub.test/pos/push', $http->sent[0]['url']);
        self::assertTrue(Pusher::verify($http->sent[0]['headers']['X-Live-Time'], $http->sent[0]['headers']['X-Live-Signature'], (string) $http->sent[0]['body'], self::SECRET));
    }

    public function testAPusherNeedsHttps(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        // a plain-HTTP hub on purpose: the constructor must refuse it
        $pusher = new Pusher('http://hub.radianceph.com', 'pos', self::SECRET); // NOSONAR
        self::fail('accepted ' . $pusher::class);
    }

    public function testACardIsCreated(): void
    {
        $http = new FakeTransport([FakeTransport::json(201, ['data' => ['id' => 9, 'title' => 'T']])]);
        $board = new Board('tok', transport: $http);
        self::assertSame(9, $board->createCard(108, 'T', 'D', ['priority' => 'high'])['id']);
        self::assertSame('https://board.radianceph.com/api/v1/lists/108/cards', $http->sent[0]['url']);
        self::assertSame('{"title":"T","description":"D","priority":"high"}', $http->sent[0]['body']);
        self::assertSame('Bearer tok', $http->sent[0]['headers']['Authorization']);
    }

    public function testBoardErrorsCarryFieldsAndRetryAfter(): void
    {
        $board = new Board('tok', transport: new FakeTransport([
            FakeTransport::json(422, ['message' => 'Invalid', 'errors' => ['title' => ['required']]]),
            FakeTransport::json(429, ['message' => 'Slow down'], ['retry-after' => '30']),
            null,
        ]));
        foreach ([[422, ['title' => ['required']], null], [429, null, 30], [0, null, null]] as [$status, $errors, $retry]) {
            try {
                $board->comment(1, 'x');
                self::fail('no exception');
            } catch (BoardException $e) {
                self::assertSame([$status, $errors, $retry], [$e->status, $e->errors, $e->retryAfter]);
            }
        }
    }

    public function testAHeaderWithALineBreakIsRefusedBeforeSending(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new \Radiance\Sdk\Http\CurlTransport())->send('GET', 'https://127.0.0.1:1/', ['x-flow-actor' => "bassi\r\nX-Evil: 1"]);
    }

    public function testAnAttachmentIsMultipart(): void
    {
        $http = new FakeTransport([FakeTransport::json(201, ['data' => ['id' => 3]])]);
        (new Board('tok', transport: $http))->attach(5, 'log "1".txt', 'hello', 'text/plain');
        $sent = $http->sent[0];
        self::assertStringStartsWith('multipart/form-data; boundary=', $sent['headers']['Content-Type']);
        self::assertStringContainsString('filename="log _1_.txt"', (string) $sent['body']);
        self::assertStringContainsString("\r\n\r\nhello\r\n", (string) $sent['body']);
    }
}
