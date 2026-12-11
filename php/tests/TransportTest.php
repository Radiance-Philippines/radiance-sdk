<?php

declare(strict_types=1);

namespace Radiance\Sdk\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Radiance\Sdk\Http\CurlTransport;
use Radiance\Sdk\Http\StreamTransport;
use Radiance\Sdk\Http\Transport;
use Radiance\Sdk\Http\TransportException;

/** Both transports against PHP's built-in server on 127.0.0.1 */
final class TransportTest extends TestCase
{
    /** @var resource|null */
    private static $server = null;

    private static string $dir = '';

    private static int $port = 0;

    public static function setUpBeforeClass(): void
    {
        self::$dir = sys_get_temp_dir() . '/radiance-sdk-http-' . bin2hex(random_bytes(4));
        mkdir(self::$dir);
        file_put_contents(self::$dir . '/index.php', <<<'PHP'
            <?php
            if ($_SERVER['REQUEST_URI'] === '/redirect') { header('Location: /elsewhere', true, 302); exit; }
            http_response_code($_SERVER['REQUEST_URI'] === '/teapot' ? 418 : 200);
            header('Content-Type: application/json');
            header('Retry-After: 7');
            echo json_encode(['method' => $_SERVER['REQUEST_METHOD'], 'body' => file_get_contents('php://input'), 'auth' => $_SERVER['HTTP_AUTHORIZATION'] ?? null]);
            PHP);
        $sock = stream_socket_server('tcp://127.0.0.1:0');
        self::assertNotFalse($sock);
        self::$port = (int) substr((string) stream_socket_get_name($sock, false), strrpos((string) stream_socket_get_name($sock, false), ':') + 1);
        fclose($sock);
        $proc = proc_open([PHP_BINARY, '-S', '127.0.0.1:' . self::$port, '-t', self::$dir], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        self::assertIsResource($proc);
        self::$server = $proc;
        for ($i = 0; $i < 50; $i++) {
            $c = @fsockopen('127.0.0.1', self::$port);
            if ($c !== false) {
                fclose($c);
                break;
            }
            usleep(100_000);
        }
    }

    public static function tearDownAfterClass(): void
    {
        if (is_resource(self::$server)) {
            proc_terminate(self::$server);
            proc_close(self::$server);
        }
        @unlink(self::$dir . '/index.php');
        @rmdir(self::$dir);
    }

    /** @return iterable<string, array{Transport}> */
    public static function transports(): iterable
    {
        yield 'curl' => [new CurlTransport()];
        yield 'streams' => [new StreamTransport()];
    }

    #[DataProvider('transports')]
    public function testAPostComesBackWithStatusBodyAndHeaders(Transport $http): void
    {
        $r = $http->send('POST', 'http://127.0.0.1:' . self::$port . '/teapot', ['Authorization' => 'Bearer t', 'Content-Type' => 'application/json'], '{"a":1}', 5);
        self::assertSame(418, $r->status);
        self::assertSame(['method' => 'POST', 'body' => '{"a":1}', 'auth' => 'Bearer t'], $r->json());
        self::assertSame('7', $r->header('Retry-After'));
    }

    #[DataProvider('transports')]
    public function testARedirectIsNotFollowed(Transport $http): void
    {
        $r = $http->send('GET', 'http://127.0.0.1:' . self::$port . '/redirect', [], null, 5);
        self::assertSame(302, $r->status);
    }

    #[DataProvider('transports')]
    public function testNoServerIsATransportError(Transport $http): void
    {
        $this->expectException(TransportException::class);
        $http->send('GET', 'http://127.0.0.1:1/', [], null, 2);
    }

    #[DataProvider('transports')]
    public function testAHeaderWithALineBreakIsRefused(Transport $http): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $http->send('GET', 'http://127.0.0.1:' . self::$port . '/', ['x-flow-actor' => "bassi\r\nX-Evil: 1"]);
    }
}
