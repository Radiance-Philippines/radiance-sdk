<?php

declare(strict_types=1);

namespace Radiance\Sdk\Flow;

/**
 * The run leases already used, in one JSON file (lease => when it was used), under flock, so a replayed request is
 * refused. Each lease is kept for a time window, never by count: a count limit lets a flood of new leases push an old
 * one out while its signed request can still be sent again (found by Aikido in POS v3 as Improper Authentication).
 * The default window is the time skew each way plus a minute. The file lives outside the web root.
 *
 * The format is the one POS v3 has written since #362 (run/flow-leases.json); an old list of lease strings counts as
 * used now.
 */
final class LeaseBook
{
    public const KEEP = 2 * Run::MAX_SKEW + 60;

    public function __construct(private readonly string $file, private readonly int $keepSeconds = self::KEEP)
    {
    }

    /** Takes the lease; false when it was taken before (or the book cannot be locked: fail closed) */
    public function take(string $lease, ?int $now = null): bool
    {
        $now ??= time();
        if ($lease === '') {
            return false;
        }
        $dir = dirname($this->file);
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            return false;
        }
        $fh = @fopen($this->file, 'c+');
        if ($fh === false) {
            return false;
        }
        if (!flock($fh, LOCK_EX)) {
            fclose($fh);

            return false;
        }
        try {
            $read = json_decode((string) stream_get_contents($fh), true);
            $read = is_array($read) ? $read : [];
            $legacy = array_is_list($read);
            $used = [];
            foreach ($read as $k => $v) {
                // told apart by the value, never by the key's type: PHP turns a numeric lease ("12345") into an int key
                if (is_int($v)) {
                    [$id, $at] = [(string) $k, $v];
                } elseif ($legacy && is_string($v)) {
                    [$id, $at] = [$v, $now];
                } else {
                    continue;
                }
                if ($at > $now - $this->keepSeconds) {
                    $used[$id] = $at;
                }
            }
            if (isset($used[$lease])) {
                return false;
            }
            $used[$lease] = $now;
            rewind($fh);
            ftruncate($fh, 0);
            fwrite($fh, (string) json_encode($used, JSON_FORCE_OBJECT | JSON_UNESCAPED_SLASHES));
            fflush($fh);

            return true;
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }
}
