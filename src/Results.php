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
    /** @var int|null Seconds the seat has by the server's own clock (signed end minus signed issued_at). */
    public $expiresIn;
}

/** Answer of LicenseClient::readVariables(). */
final class RemoteVariables
{
    /** @var array<string,string> The variables this key may see, name to value. Signed. */
    public $values;
    /**
     * @var string[] Variables that are set, but that the server could not read: they are missing
     * from $values. NOT covered by the signature: for a message or your log, not for a decision.
     */
    public $unreadable;

    /** @internal */
    public function __construct(array $values, array $unreadable)
    {
        $this->values = $values;
        $this->unreadable = $unreadable;
    }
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
    /** @var bool A newer version exists but the key's end date has passed: a key with perpetual fallback keeps its versions, and renewing it brings updates back. NOT covered by the signature. */
    public $updatesEnded = false;
    /** @var string|null With $updatesEnded: when the key's updates ended (ISO 8601). */
    public $updatesUntil;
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
    /** @var string|null Format 2: the key's id and its last 4 characters (the key itself is not in the file). */
    public $licenseId;
    /** @var string|null */
    public $keyHint;
    /** @var int|null When the file was made (Unix time). */
    public $issuedAt;
    /** @var string|null The file's own id: a return code names it (null in older files). */
    public $grantId;
    /** @var string|null In a file answering a request code: that request's one-time number. */
    public $nonce;
    /** @var int|null In a file answering a request code: by when (Unix time) it must be taken. */
    public $activateBy;
    /** @var bool True when the seller wants the file renewed before it ends (check-in): see createOfflineRenewal(). */
    public $renewable = false;
    /** @var int|null In a renewable file: when the key itself ends (Unix time), null = never. */
    public $keyExpiresAt;
    /** @var int|null Offline credits: how many of the key's usage credits the app may spend with this file (useOfflineCredits()); null = none. */
    public $credits;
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

/** What useOfflineCredits() reports. */
final class OfflineCredits
{
    /** @var int Spent from this file so far. */
    public $used;
    /** @var int Left in this file. */
    public $remaining;
    /** @var int What the file carries. */
    public $credits;

    public function __construct(int $used, int $remaining, int $credits)
    {
        $this->used = $used;
        $this->remaining = $remaining;
        $this->credits = $credits;
    }
}

/** A code for the offline machine to show, and the page address with it (for a QR code). */
final class OfflineCode
{
    /** @var string */
    public $code;
    /** @var string */
    public $url;
    /** @var string|null The request's one-time number (request codes only). */
    public $nonce;

    public function __construct(string $code, string $url, ?string $nonce = null)
    {
        $this->code = $code;
        $this->url = $url;
        $this->nonce = $nonce;
    }
}
