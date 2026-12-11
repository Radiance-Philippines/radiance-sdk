<?php

declare(strict_types=1);

namespace Radiance\Sdk\Flow;

/**
 * The run leases already used, in one file (newest kept), so a replayed request is refused. The file lives outside the
 * web root; flock keeps two requests from writing at once.
 */
final class LeaseBook
{
    public function __construct(private readonly string $file, private readonly int $keep = 500)
    {
    }

    /** Takes the lease; false when it was taken before */
    public function take(string $lease): bool
    {
        $dir = dirname($this->file);
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new \RuntimeException("cannot create {$dir}");
        }
        $fh = fopen($this->file, 'c+');
        if ($fh === false) {
            throw new \RuntimeException("cannot open {$this->file}");
        }
        try {
            flock($fh, LOCK_EX);
            $seen = array_values(array_filter(explode("\n", (string) stream_get_contents($fh)), static fn (string $l): bool => $l !== ''));
            if (in_array($lease, $seen, true)) {
                return false;
            }
            $seen[] = $lease;
            $seen = array_slice($seen, -max(1, $this->keep));
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, implode("\n", $seen) . "\n");
            fflush($fh);

            return true;
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }
}
