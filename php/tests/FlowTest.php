<?php

declare(strict_types=1);

namespace Radiance\Sdk\Tests;

use PHPUnit\Framework\TestCase;
use Radiance\Sdk\Flow\Client;
use Radiance\Sdk\Flow\FlowException;
use Radiance\Sdk\Flow\LeaseBook;
use Radiance\Sdk\Flow\Run;

final class FlowTest extends TestCase
{
    private const BODY = '{"job":{"id":"j1","spec":{"name":"posv3.snapshot","payload":"eyJhIjoxfQ==","params":{"shop":"demo"}},"checkpoint":"Y3A="},"fence":"42","lease":"abcd","attempt":2,"deadline":"1763240700000"}';

    public function testADispatchIsConnectJson(): void
    {
        $http = new FakeTransport([FakeTransport::json(200, ['job' => ['id' => 'j1'], 'deduplicated' => false])]);
        $flow = new Client('https://flow.test/', 'tok', transport: $http);
        $r = $flow->dispatch(['name' => 'x', 'params' => [], 'payload' => Client::payload(['a' => 1])], 'req-1');
        self::assertSame('j1', $r['job']['id']);
        $sent = $http->sent[0];
        self::assertSame('https://flow.test/radiance.flow.v1.Jobs/Dispatch', $sent['url']);
        self::assertSame('Bearer tok', $sent['headers']['Authorization']);
        self::assertSame('1', $sent['headers']['Connect-Protocol-Version']);
        self::assertSame('{"spec":{"name":"x","payload":"eyJhIjoxfQ=="},"requestId":"req-1"}', $sent['body'], 'empty params are left out');
    }

    public function testAnEmptyMessageIsAnObject(): void
    {
        $http = new FakeTransport([FakeTransport::json(200, [])]);
        (new Client('https://flow.test', 'tok', transport: $http))->call('Monitor/Overview');
        self::assertSame('{}', $http->sent[0]['body']);
    }

    public function testErrorsCarryTheirConnectCode(): void
    {
        $flow = new Client('https://flow.test', 'tok', transport: new FakeTransport([FakeTransport::json(403, ['code' => 'permission_denied', 'message' => 'no']), null, FakeTransport::json(502, 'x')]));
        foreach (['permission_denied', 'unavailable', 'unavailable'] as $want) {
            try {
                $flow->call('Jobs/Get', ['id' => 'x']);
                self::fail('no exception');
            } catch (FlowException $e) {
                self::assertSame($want, $e->flowCode);
            }
        }
    }

    public function testCompleteSaysWhenFenced(): void
    {
        $flow = new Client('https://flow.test', 'tok', transport: new FakeTransport([FakeTransport::json(200, ['accepted' => false, 'reason' => 'fenced'])]));
        self::assertFalse($flow->complete('j1', 'l', true, outputs: ['rows' => 12]));
    }

    public function testARunRequestIsSignedOverPathTimeAndBody(): void
    {
        $sig = Run::sign('s3cret', '/_flow/run', '1763240400', self::BODY);
        self::assertNull(Run::verify('s3cret', '/_flow/run', '1763240400', $sig, self::BODY, 1763240400));
        self::assertSame('signature', Run::verify('s3cret', '/api/flow/run', '1763240400', $sig, self::BODY, 1763240400));
        self::assertSame('signature', Run::verify('other', '/_flow/run', '1763240400', $sig, self::BODY, 1763240400));
        self::assertSame('signature', Run::verify('s3cret', '/_flow/run', '1763240400', $sig, '{}', 1763240400));
        self::assertSame('time', Run::verify('s3cret', '/_flow/run', '1763240400', $sig, self::BODY, 1763240521));
        self::assertSame('time', Run::verify('s3cret', '/_flow/run', null, $sig, self::BODY, 1763240400));
    }

    public function testTheSignatureMatchesTheRustCrate(): void
    {
        // the same vector as crates/radiance-flow (sign → verify); both follow PROTOCOL.md §2
        self::assertSame("POST\n/_flow/run\n1000\n" . hash('sha256', 'x'), Run::stringToSign('/_flow/run', '1000', 'x'));
    }

    public function testARunIsRead(): void
    {
        $run = Run::parse(self::BODY);
        self::assertNotNull($run);
        self::assertSame(['posv3.snapshot', 'demo', 2, 'abcd', ['a' => 1], 'cp'], [$run->name(), $run->param('shop'), $run->attempt(), $run->lease(), $run->payloadJson(), $run->checkpoint()]);
        self::assertNull(Run::parse('{}'));
    }

    public function testLinesAreNdjson(): void
    {
        self::assertSame("{\"type\":\"log\",\"data\":\"hi\"}\n", Run::log('hi'));
        self::assertSame("{\"type\":\"result\",\"ok\":false,\"error\":\"boom\",\"no_retry\":true}\n", Run::result(false, 'boom', noRetry: true));
        self::assertSame("{\"type\":\"result\",\"ok\":true,\"outputs\":{\"rows\":\"12\"}}\n", Run::result(true, outputs: ['rows' => 12]));
    }

    public function testALeaseWorksOnce(): void
    {
        $file = sys_get_temp_dir() . '/radiance-sdk-leases-' . bin2hex(random_bytes(4));
        try {
            $book = new LeaseBook($file);
            self::assertTrue($book->take('a', 1000));
            self::assertFalse($book->take('a', 1000));
            self::assertFalse($book->take('', 1000));
            // a flood of new leases never pushes an old one out while its request is still good
            for ($i = 0; $i < 600; $i++) {
                $book->take("flood-{$i}", 1001);
            }
            self::assertFalse($book->take('a', 1000 + LeaseBook::KEEP - 1));
            self::assertTrue($book->take('a', 1000 + LeaseBook::KEEP + 5), 'forgotten after the window');
            self::assertSame(['a'], array_keys(json_decode((string) file_get_contents($file), true)));
        } finally {
            @unlink($file);
        }
    }

    public function testALeaseBookReadsThePosFileAndItsOldList(): void
    {
        $file = sys_get_temp_dir() . '/radiance-sdk-leases-' . bin2hex(random_bytes(4));
        try {
            file_put_contents($file, '["legacy"]');
            self::assertFalse((new LeaseBook($file))->take('legacy', 5000), 'an old list counts as used now');
            // a numeric lease becomes an int key in PHP: it must still be remembered
            @unlink($file);
            self::assertTrue((new LeaseBook($file))->take('12345', 2000));
            self::assertTrue((new LeaseBook($file))->take('0', 2000));
            self::assertFalse((new LeaseBook($file))->take('12345', 2001));
            self::assertFalse((new LeaseBook($file))->take('0', 2001));
            file_put_contents($file, '{"old":1000,"new":1290}');
            self::assertFalse((new LeaseBook($file))->take('new', 1300));
            self::assertTrue((new LeaseBook($file))->take('old', 1301));
        } finally {
            @unlink($file);
        }
    }
}
