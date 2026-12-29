<?php
declare(strict_types=1);

namespace Licers;

/** Every error of this SDK. */
class LicenseException extends \RuntimeException
{
}

/** The license server could not be reached. That is not "unlicensed". */
class NetworkException extends LicenseException
{
}

/** The server asked to slow down (HTTP 429). Temporary: not a verdict on the key. */
class RateLimitedException extends NetworkException
{
    /** @var string|null The server's reason, when it gave one: "quota_exceeded" (the seller's monthly check quota is used up; the message is the seller's text). */
    public $reason = null;
    /** @var int|null The wait the server asked for, in seconds, when it said one. */
    public $retryAfter = null;

    public function __construct(string $message, ?string $reason = null, ?int $retryAfter = null)
    {
        parent::__construct($message);
        $this->reason = $reason;
        $this->retryAfter = $retryAfter;
    }
}

/** The server answered 5xx: an outage, not a verdict on the key. */
class ServerException extends NetworkException
{
}

/** Not a usable reply, for example the page of a proxy. Treat it like a network problem. */
class ProtocolException extends LicenseException
{
}

/** A forged, edited or replayed answer (or license file). Refuse. */
class SignatureException extends LicenseException
{
}

/** The server refused the key: invalid, expired, revoked, blocked... */
class InvalidLicenseException extends LicenseException
{
    /**
     * @var string|null The server's reason, when it gave one (deactivate(): "invalid_key",
     * "not_activated", "deactivation_off", "deactivation_limit"). Not getCode(): that is PHP's own.
     */
    public $reason = null;
}

/** Correctly signed, but for another of your products. */
class ProductMismatchException extends LicenseException
{
}

/** Not enough usage credits. Nothing was spent. */
class UsageExceededException extends LicenseException
{
    /** @var array<string,mixed> What the server reported (unsigned: for messages only). */
    public $usage = [];

    /** @param array<string,mixed> $usage */
    public function __construct(string $message, array $usage = [])
    {
        parent::__construct($message);
        $this->usage = $usage;
    }
}

/** No floating seat is free, or a held seat was lost. */
class SeatUnavailableException extends LicenseException
{
}

/** Wrong settings, for example a malformed public key. */
class ConfigException extends LicenseException
{
}

/**
 * A sign-in token stopped working (signed out, or the license ended). Forget it and
 * sign in again. An InvalidLicenseException, so existing catch blocks still apply.
 */
class SignedOutException extends InvalidLicenseException
{
}

/** Signing in could not start or go on (sign-in is off for the product...). */
class SignInException extends LicenseException
{
    /** @var int HTTP status, or 0 */
    public $status = 0;

    public function __construct(string $message, int $status = 0)
    {
        parent::__construct($message);
        $this->status = $status;
    }
}

/** The customer declined the sign-in. */
class SignInDeniedException extends SignInException
{
}

/** The sign-in code ran out before it was approved. */
class SignInExpiredException extends SignInException
{
}
