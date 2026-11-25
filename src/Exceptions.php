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
