<?php
declare(strict_types=1);

namespace Licers;

/** Outcome of LicenseClient::validate(). */
final class ValidationResult
{
    /** @var bool */
    public $valid = false;
    /** @var string|null */
    public $productId;
    /** @var string|null ISO date, or null for a lifetime key. */
    public $expiresAt;
    /** @var array<string,mixed> Signed entitlements, for example ['pro' => true]. */
    public $features = [];
    /** @var Usage|null Signed credit balance of a usage-based key. */
    public $usage;
    /** @var string|null The server's message when not valid. */
    public $error;
    /** @var string|null The server's signed "please upgrade" message for the developer. */
    public $notice;
    /** @var bool True when this is a stored answer (see validateCached). */
    public $cached = false;
    /** @var bool True when the key was a sign-in token that stopped working: sign in again. */
    public $signedOut = false;
    /** @var int Unix time of the signed answer; 0 when not valid. */
    public $issuedAt = 0;
    /** @var array<string,mixed> */
    public $raw = [];

    /**
     * A signed entitlement, or the default when the key doesn't have it.
     * @param mixed $default
     * @return mixed
     */
    public function feature(string $name, $default = null)
    {
        return array_key_exists($name, $this->features) ? $this->features[$name] : $default;
    }
}

/** A credit balance from a signed answer. */
final class Usage
{
    /** @var int */
    public $used;
    /** @var int|null null = no cap */
    public $limit;
    /** @var int|null null = no cap */
    public $remaining;
    /** @var string|null null (one-time pack), "daily" or "monthly" */
    public $reset;
    /** @var string|null */
    public $resetsAt;
    /** @var int Credits this call spent (0 for a read). */
    public $spent;

    public function __construct(int $used, ?int $limit, ?string $reset, ?string $resetsAt, int $spent)
    {
        $this->used = $used;
        $this->limit = $limit;
        $this->remaining = $limit === null ? null : max(0, $limit - $used);
        $this->reset = $reset;
        $this->resetsAt = $resetsAt;
        $this->spent = $spent;
    }
}

/** A floating seat. */
final class Lease
{
    /** @var string */
    public $leaseId;
    /** @var string */
    public $productId;
    /** @var string */
    public $expiresAt;
    /** @var int Seconds between heartbeats. */
    public $interval;
    /** @var int */
    public $seatsUsed;
    /** @var int */
    public $seatsMax;
    /** @var string|null From a license server: when its server file ends. No seat lasts beyond it. */
    public $notAfter;
}

/** Answer of LicenseClient::checkUpdate(). */
final class UpdateInfo
{
    /** @var bool */
    public $updateAvailable;
    /** @var string|null */
    public $version;
    /** @var string */
    public $channel;
    /** @var string */
    public $productId;
    /** @var string|null */
    public $filename;
    /** @var int */
    public $size;
    /** @var string|null The file's SHA-256 (hex), signed; null when the seller gave none. Check a download with LicenseClient::verifyDownload(). */
    public $sha256;
    /** @var string|null NOT covered by the signature: check it is https on a host you expect. */
    public $downloadUrl;
    /** @var string|null NOT covered by the signature. */
    public $notes;
}

/** The signed content of a verified offline .lic file. */
final class OfflineLicense
{
    /** @var string */
    public $key;
    /** @var string */
    public $productId;
    /** @var string|null */
    public $customer;
    /** @var int|null Unix time, or null for no expiry. */
    public $expiresAt;
    /** @var string|null The device the file is locked to (null = any). */
    public $hwid;
    /** @var string|null "windows", "macos", "linux" or null (any). */
    public $osLock;
    /** @var array<string,mixed> */
    public $features = [];
    /** @var array<string,mixed> */
    public $raw = [];

    /**
     * @param mixed $default
     * @return mixed
     */
    public function feature(string $name, $default = null)
    {
        return array_key_exists($name, $this->features) ? $this->features[$name] : $default;
    }
}
