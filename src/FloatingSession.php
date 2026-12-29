<?php
declare(strict_types=1);

namespace Licers;

/**
 * A held floating seat, for command-line tools and workers. PHP has no background
 * thread, so call keepAlive() in your loop, at least once a minute: it asks the server
 * only when a heartbeat is due.
 */
final class FloatingSession
{
    private const GRACE = 30;

    /** @var LicenseClient */
    private $client;
    /** @var Lease|null */
    private $lease;
    /** @var float */
    private $next = 0.0;
    /** @var float after this an unconfirmed seat is given up */
    private $deadline = 0.0;
    /** @var int */
    private $interval;
    /** @var string|null */
    private $lost;
    /** @var float|null from a license server: when its signed file ends (on clock()); each heartbeat
     *  brings the file in use now, so a renewed one moves the end */
    private $notAfter;
    /** @var int */
    public $seatsUsed;
    /** @var int */
    public $seatsMax;

    public function __construct(LicenseClient $client, Lease $lease)
    {
        $this->client = $client;
        $this->lease = $lease;
        $this->seatsUsed = $lease->seatsUsed;
        $this->seatsMax = $lease->seatsMax;
        $this->interval = max(15, $lease->interval);
        if ($lease->notAfter !== null && ($t = strtotime($lease->notAfter)) !== false) {
            $this->notAfter = self::clock() + ($t - time());
        }
        $this->extend($lease->expiresAt, $lease->expiresIn);
    }

    public function __destruct()
    {
        $this->stop();
    }

    /** No network. */
    public function active(): bool
    {
        return $this->lease !== null && self::clock() < $this->deadline;
    }

    /** Send a heartbeat if one is due. Throws SeatUnavailableException once the seat is gone. */
    public function keepAlive(): void
    {
        if ($this->lease !== null && self::clock() >= $this->next) {
            $r = $this->client->heartbeat($this->lease->leaseId);
            [$state, $end] = $r;
            if ($state === 'held') {
                if (isset($r[3])) {
                    $this->notAfter = self::clock() + $r[3];
                }
                $this->extend((string) $end, $r[2] ?? null);
            } elseif ($state === 'lost') {
                $this->lease = null;
                $this->lost = 'The seat was taken back by the server.';
            } else {
                $this->next = self::clock() + min(10, $this->interval);
            }
        }
        if (!$this->active()) {
            throw new SeatUnavailableException($this->lost ?? 'The seat could not be renewed.');
        }
    }

    /** Free the seat. */
    public function stop(): void
    {
        if ($this->lease !== null) {
            $id = $this->lease->leaseId;
            $this->lease = null;
            $this->lost = 'The session was stopped.';
            $this->client->release($id);
        }
    }

    // From the length the server gave, on a clock that can't be set back. $left is the
    // time by the server's own clock (signed end minus signed issued_at): it wins over
    // this computer's clock, which may be an hour off.
    private function extend(string $end, ?int $left = null): void
    {
        $t = strtotime($end);
        $raw = $left !== null ? min($left, 86400) : ($t === false ? 2 * $this->interval : min($t - time(), 86400));
        $left = max(0, $raw);
        // The seat lasts what the server signed plus the grace, never more (a short
        // lease is not stretched to the interval, and the grace of a lease already past
        // its end is only what is left of it), and is renewed before it ends.
        $this->deadline = self::clock() + max(0, $raw + self::GRACE);
        $this->next = self::clock() + ($left > 0 ? min($this->interval, max(1, $left / 2)) : $this->interval);
        // Nothing, not even the grace for a lost connection, runs past the server file.
        if ($this->notAfter !== null) {
            $this->deadline = min($this->deadline, $this->notAfter);
            // Asked again halfway: a file renewed before the end is seen in time.
            $toEnd = $this->notAfter - self::clock();
            $this->next = min($this->next, self::clock() + ($toEnd > 2 ? $toEnd / 2 : $toEnd));
        }
    }

    private static function clock(): float
    {
        return hrtime(true) / 1e9;
    }
}
