<?php
declare(strict_types=1);

namespace Licers;

/**
 * Verifies license keys against a Licers server. Every answer the app relies on is
 * Ed25519-signed with your account key and checked here, with a fresh nonce each call,
 * so a fake or replayed server answer is refused.
 */
final class LicenseClient
{
    /** This SDK's version, sent in the User-Agent. */
    public const VERSION = '2.2.0';
    /** The hosted Licers API. Change it with the api_url option (a local license server). */
    public const DEFAULT_API = 'https://licers.com';
    private const MAX_ANSWER = 1048576;

    /** @var string raw 32 bytes */
    private $pk;
    /** @var string */
    private $apiUrl;
    /** @var float */
    private $timeout;
    /** @var string|null */
    private $productId;
    /** @var string|null */
    private $appVersion;
    /** @var string|null */
    private $hwid;
    /** @var callable|null */
    private $transport;
    /** @var callable|null */
    private $onNotice;
    /** @var array<string,bool> */
    private static $noticed = [];
    /** @var array<string,array<string,mixed>> server files already checked */
    private $serverFiles = [];
    /** Ids of seat checkouts whose answer never came, per key and device: the next lease()
     *  sends the same id, so the server doesn't hold the seat a second time. */
    private $seatAsks = [];
    /** @var bool api_url is a customer's own Licers License Server */
    private $localServer = false;

    /**
     * @param array{product_id?:string,app_version?:string,hwid?:string,api_url?:string,timeout?:float|int,transport?:callable,on_notice?:callable,local_server?:bool} $options
     *   product_id  the product this build is licensed for (recommended: one keypair signs for your whole account)
     *   app_version your app's version, shown in Analytics
     *   hwid        what counts as the device: Device::id() by default, Device::site($url) for a website
     *   transport   function (string $url, string $json, array $headers, float $timeout): array{0:int,1:string}; throws NetworkException
     *   local_server true when api_url is a customer's own Licers License Server. Only then is an answer
     *               signed by a license server's key accepted, and only for validate, lease and heartbeat:
     *               usage credits, remote variables and update checks always need your account's signature
     */
    public function __construct(string $publicKey, array $options = [])
    {
        foreach (array_keys($options) as $k) {
            if (!in_array($k, ['product_id', 'app_version', 'hwid', 'api_url', 'timeout', 'transport', 'on_notice', 'local_server'], true)) {
                throw new ConfigException('Unknown option: ' . $k);
            }
        }
        $this->pk = self::publicKey($publicKey);
        $this->apiUrl = self::safeApi(rtrim((string) ($options['api_url'] ?? self::DEFAULT_API), '/'), ($options['local_server'] ?? false) === true);
        $this->timeout = (float) ($options['timeout'] ?? 5);
        $this->productId = isset($options['product_id']) ? (string) $options['product_id'] : null;
        $this->appVersion = isset($options['app_version']) ? substr((string) $options['app_version'], 0, 60) : null;
        $this->hwid = isset($options['hwid']) ? substr((string) $options['hwid'], 0, 256) : null;
        $this->transport = $options['transport'] ?? null;
        $this->onNotice = $options['on_notice'] ?? null;
        $this->localServer = ($options['local_server'] ?? false) === true;
        if ($this->timeout <= 0) {
            throw new ConfigException('timeout must be more than 0');
        }
    }

    /** @var bool */
    private static $warnedHttp = false;

    /**
     * The address calls go to. Licers itself is always reached over https; any other
     * plain http address works, with one line in the error log, unless it is this
     * computer or a license server on the customer's own network (local_server).
     */
    private static function safeApi(string $url, bool $localServer): string
    {
        if (!preg_match('~\Ahttp://(\[[^\]]*\]|[^/:?#]*)(?::80(?=[/?#]|\z))?(.*)\z~is', $url, $m)) {
            return $url;
        }
        $host = strtolower($m[1]);
        if ($host === 'licers.com' || substr($host, -11) === '.licers.com') {
            return 'https://' . $host . $m[2];
        }
        if (!$localServer && $host !== 'localhost' && strncmp($host, '127.', 4) !== 0 && $host !== '[::1]' && !self::$warnedHttp) {
            self::$warnedHttp = true;
            if ((string) getenv('LICERS_NO_NOTICE') === '') {
                error_log('[licers] api_url http://' . $host . ' is not encrypted: anyone on the network can read the license key. Use https://. A later version will refuse this address (a license server on your own network is fine: local_server).');
            }
        }
        return $url;
    }

    // ---- validation ---------------------------------------------------------------

    /**
     * Check a key online. A refused key is a result with valid === false; a forged or
     * replayed answer throws SignatureException; no connection throws NetworkException.
     */
    public function validate(string $key): ValidationResult
    {
        return $this->online($key)[0];
    }

    /**
     * For web apps, where every request is a new process: ask the server at most every
     * $fresh seconds, and keep going on the last signed yes for $grace seconds when the
     * server can't be reached. The stored answer is signed, so editing the file can't
     * make a license. Put it outside the web root.
     */
    public function validateCached(string $key, string $file, int $fresh = 3600, int $grace = 259200): ValidationResult
    {
        $now = time();
        $id = hash('sha256', $key . '|' . $this->device());
        $c = self::readCache($file, $id);
        $stored = isset($c['answer']) && is_array($c['answer']) ? $this->stored($c['answer'], $now, $grace) : null;
        if ($stored !== null && $now - $stored->issuedAt < $fresh) {
            return $stored;
        }
        // A refusal or an outage is remembered for a short time, so a busy site doesn't
        // ask (or wait) on every page view.
        if ($stored === null && isset($c['refused'], $c['at']) && is_string($c['refused']) && is_int($c['at']) && $c['at'] <= $now && $now - $c['at'] < 300) {
            $r = new ValidationResult();
            $r->error = $c['refused'];
            $r->cached = true;
            return $r;
        }
        if (isset($c['down']) && is_int($c['down']) && $c['down'] <= $now && $now - $c['down'] < 60) {
            if ($stored !== null) {
                return $stored;
            }
            throw new NetworkException('The license server could not be reached a moment ago');
        }
        try {
            [$r, $answer] = $this->online($key);
        } catch (LicenseException $e) {
            if ($e instanceof NetworkException || $e instanceof ProtocolException) {
                self::writeCache($file, ['id' => $id, 'down' => $now] + ($stored !== null ? ['answer' => $c['answer']] : []));
                if ($stored !== null) {
                    return $stored;
                }
            }
            throw $e;
        }
        self::writeCache($file, $r->valid ? ['id' => $id, 'answer' => $answer] : ['id' => $id, 'refused' => $r->error, 'at' => $now]);
        return $r;
    }

    /** @return array{0:ValidationResult,1:array<string,mixed>|null} the result, and what to store of the signed answer */
    private function online(string $key): array
    {
        $hwid = $this->device();
        $n = self::nonce();
        $body = $this->pinned(self::keyBody($key) + ['hwid' => $hwid, 'nonce' => $n, 'device_name' => substr((string) (strncmp($hwid, 'site:', 5) === 0 ? substr($hwid, 5) : php_uname('n')), 0, 100), 'platform' => PHP_OS_FAMILY . ' ' . php_uname('r')]);
        if ($this->appVersion !== null) {
            $body['app_version'] = $this->appVersion;
        }
        [$status, $d] = $this->post('/api/v1/validate', $body);
        // Throttled is "try again later", like an outage: validateCached keeps the
        // last signed yes (within its grace) instead of turning it into a refusal.
        if ($status === 429) {
            throw new RateLimitedException('The license server asked to slow down (HTTP 429). Try again in a minute.');
        }
        $r = new ValidationResult();
        $r->raw = $d;
        if ($status !== 200 || ($d['valid'] ?? null) !== true) {
            $r->error = isset($d['error']) && is_string($d['error']) ? $d['error'] : 'License is not valid';
            $r->signedOut = ($d['signed_out'] ?? null) === true;
            return [$r, null];
        }
        try {
            $this->answerKey($d);
        } catch (InvalidLicenseException $e) {
            $r->error = $e->getMessage();
            return [$r, null];
        }
        if (($d['nonce'] ?? null) !== $n) {
            // Only after the signature: an edited nonce must read as forged, not as a replay.
            $this->signedValidation($d, $hwid);
            throw new SignatureException('Nonce mismatch — possible replay');
        }
        $this->signedValidation($d, $hwid);
        $this->fill($r, $d, $hwid);
        $answer = [];
        foreach (['product_id', 'expires_at', 'nonce', 'issued_at', 'features_b64', 'signature', 'server_file'] as $f) {
            $answer[$f] = $d[$f] ?? null;
        }
        return [$r, $answer];
    }

    /** @param array<string,mixed> $d */
    private function signedValidation(array $d, string $hwid): void
    {
        if (!isset($d['signature']) || !is_string($d['signature'])) {
            throw new SignatureException('Response was not signed — refusing to trust it');
        }
        if (!isset($d['issued_at']) || !is_int($d['issued_at'])) {
            throw new SignatureException('Response has no usable timestamp');
        }
        $msg = implode('|', ['pylicense.v2', self::part($d['product_id'] ?? null), $hwid, self::part($d['expires_at'] ?? null), self::part($d['nonce'] ?? null), (string) $d['issued_at'], self::part($d['features_b64'] ?? null)]);
        if (!self::verify($this->answerKey($d)[0], $msg, $d['signature'])) {
            throw new SignatureException('Signature verification failed — response may be forged');
        }
    }

    /** @param array<string,mixed> $d */
    private function fill(ValidationResult $r, array $d, string $hwid): void
    {
        // Entitlements come from the SIGNED copy, never from the plain field.
        $features = self::decodeObject(self::part($d['features_b64'] ?? null), 'entitlements');
        $this->checkProduct($d['product_id'] ?? null);
        $r->valid = true;
        $r->productId = self::part($d['product_id'] ?? null);
        $r->expiresAt = isset($d['expires_at']) && is_string($d['expires_at']) && $d['expires_at'] !== '' ? $d['expires_at'] : null;
        $r->features = $features;
        $r->issuedAt = $d['issued_at'];
        $file = $this->answerKey($d)[1];
        if ($file !== null) {
            // From a local license server, the file decides entitlements and end date.
            $r->features = $file['features'];
            $r->expiresAt = gmdate('Y-m-d\TH:i:s.000\Z', $file['expires_at']);
            return;
        }
        $r->usage = $this->validateUsage($d, $hwid);
        $r->notice = $this->notice($d);
    }

    /** @param array<string,mixed> $answer */
    private function stored(array $answer, int $now, int $grace): ?ValidationResult
    {
        try {
            $hwid = $this->device();
            $this->signedValidation($answer, $hwid);
            // Not from the future either: that is a clock that was turned back.
            if ($answer['issued_at'] > $now + 300 || $now - $answer['issued_at'] > $grace) {
                return null;
            }
            $r = new ValidationResult();
            $this->fill($r, $answer, $hwid);
            if ($r->expiresAt !== null) {
                $t = strtotime($r->expiresAt);
                if ($t === false || $t <= $now) {
                    return null;
                }
            }
            $r->cached = true;
            $r->raw = $answer;
            return $r;
        } catch (LicenseException $e) {
            return null;
        }
    }

    /** @param array<string,mixed> $d */
    private function notice(array $d): ?string
    {
        if (!isset($d['notice'], $d['notice_sig']) || !is_string($d['notice'])) {
            return null;
        }
        $msg = implode('|', ['pylicense.notice.v1', $d['notice'], self::part($d['notice_min_version'] ?? null), self::part($d['nonce']), (string) $d['issued_at']]);
        if (!self::verify($this->pk, $msg, $d['notice_sig'])) {
            return null;   // forged: ignore it, never fail
        }
        $text = substr($d['notice'], 0, 300);
        if ($this->onNotice !== null && !isset(self::$noticed[$text])) {
            self::$noticed[$text] = true;
            ($this->onNotice)($text);
        }
        return $text;
    }

    /** @param array<string,mixed> $d */
    private function validateUsage(array $d, string $hwid): ?Usage
    {
        $u = $d['usage'] ?? null;
        if (!is_array($u) || !isset($d['usage_sig']) || !is_int($u['used'] ?? null) || !(is_int($u['limit'] ?? null) || ($u['limit'] ?? null) === null)) {
            return null;
        }
        $msg = implode('|', ['pylicense.usage.v1', self::part($d['product_id'] ?? null), $hwid, '0', (string) $u['used'], self::part($u['limit'] ?? null), self::part($d['nonce']), (string) $d['issued_at']]);
        return self::verify($this->pk, $msg, $d['usage_sig']) ? self::usage($u['used'], $u['limit'] ?? null, $u, 0) : null;
    }

    // ---- usage credits ------------------------------------------------------------

    /**
     * Spend credits. The device must be activated first (validate). All or nothing. Not
     * retried: a network failure may come after the server took the credits.
     */
    public function recordUsage(string $key, int $amount = 1, ?string $opId = null): Usage
    {
        if ($amount < 0) {
            throw new ConfigException('amount must not be negative');
        }
        // $opId: one id per operation (8-64 letters, digits or . _ : -), the same on a
        // retry after a network error: the server charges it once.
        if ($opId !== null && !preg_match('/^[A-Za-z0-9._:-]{8,64}$/', $opId)) {
            throw new ConfigException('opId must be 8-64 letters, digits or . _ : -');
        }
        $hwid = $this->device();
        $n = self::nonce();
        [$status, $d] = $this->post('/api/v1/usage', $this->pinned(self::keyBody($key)) + ['hwid' => $hwid, 'amount' => $amount, 'nonce' => $n] + ($opId !== null ? ['op_id' => $opId] : []));
        if ($status !== 200) {
            $msg = isset($d['error']) && is_string($d['error']) ? $d['error'] : 'Usage could not be recorded';
            if (($d['code'] ?? null) === 'usage_exceeded') {
                throw new UsageExceededException($msg, is_array($d['usage'] ?? null) ? $d['usage'] : []);
            }
            throw self::refusal($d, $msg);
        }
        $limit = $d['limit'] ?? null;
        if (!is_int($d['used'] ?? null) || !is_int($d['amount'] ?? null) || !($limit === null || is_int($limit))) {
            throw new ProtocolException('Server sent a malformed usage answer');
        }
        if ($d['amount'] !== $amount) {
            throw new SignatureException('Usage response is for a different amount — refusing to trust it');
        }
        $this->signed($d, ['pylicense.usage.v1', $d['product_id'] ?? null, $hwid, $amount, $d['used'], $limit, $n], $n, 'Usage');
        $this->checkProduct($d['product_id'] ?? null);
        // A retry with the same op_id was charged by the earlier call: nothing spent now.
        return self::usage($d['used'], $limit, $d, ($d['duplicate'] ?? false) === true ? 0 : $amount);
    }

    /** Read the balance without spending. */
    public function getUsage(string $key): Usage
    {
        return $this->recordUsage($key, 0);
    }

    // ---- remote variables ----------------------------------------------------------

    /**
     * Every remote variable this key may see (signature-checked). One that is set but could
     * not be read is missing, the same as one that was never set: readVariables() names it.
     * @param string[]|null $names
     * @return array<string,string>
     */
    public function getVariables(string $key, ?array $names = null): array
    {
        return $this->readVariables($key, $names)->values;
    }

    /**
     * Like getVariables(), and says which variables are set but could not be read.
     * @param string[]|null $names
     */
    public function readVariables(string $key, ?array $names = null): RemoteVariables
    {
        $hwid = $this->device();
        $n = self::nonce();
        $body = $this->pinned(self::keyBody($key)) + ['hwid' => $hwid, 'nonce' => $n];
        if ($names !== null) {
            $body['names'] = array_values(array_map('strval', $names));
        }
        [$status, $d] = $this->post('/api/v1/variables', $body);
        if ($status !== 200) {
            throw self::refusal($d, 'Variables could not be fetched');
        }
        $b64 = self::part($d['vars_b64'] ?? null);
        $this->signed($d, ['pylicense.vars.v1', $d['product_id'] ?? null, $hwid, $b64, $n], $n, 'Variables');
        $this->checkProduct($d['product_id'] ?? null);
        $bad = is_array($d['unreadable'] ?? null) ? array_values(array_filter($d['unreadable'], 'is_string')) : [];
        return new RemoteVariables(array_map(static function ($v) { return is_string($v) ? $v : (is_scalar($v) ? self::part($v) : (string) json_encode($v)); }, self::decodeObject($b64, 'variables')), $bad);
    }

    /** One remote variable, or the default when it isn't set for this key. */
    public function getVariable(string $key, string $name, ?string $default = null): ?string
    {
        $all = $this->getVariables($key, [$name]);
        return array_key_exists($name, $all) ? $all[$name] : $default;
    }

    /**
     * "Deactivate this computer": frees this device's place on the key, so the customer
     * can use the key on another computer. Returns how many more the key may deactivate
     * in the seller's 30-day allowance (shared with the customer portal). Throws
     * InvalidLicenseException when refused, with $reason "invalid_key", "not_activated"
     * (this computer is not on the key), "deactivation_off" or "deactivation_limit" (the
     * seller's rules; the message says whom to contact); NetworkException (also
     * RateLimitedException) when the server could not be reached: the computer may still
     * be activated. Forget the key on this device after a success.
     */
    public function deactivate(string $key): int
    {
        [$status, $d] = $this->post('/api/v1/deactivate', $this->pinned(self::keyBody($key) + ['hwid' => substr($this->device(), 0, 256)]));
        if ($status !== 200 || ($d['deactivated'] ?? null) !== true) {
            $e = self::refusal($d, 'The computer could not be deactivated');
            $e->reason = isset($d['code']) && is_string($d['code']) ? $d['code'] : null;
            throw $e;
        }
        $left = $d['removals_left'] ?? 0;
        return is_int($left) && $left > 0 ? $left : 0;
    }

    // ---- floating seats -------------------------------------------------------------

    /** Take a seat. Signed and verified; throws SeatUnavailableException when all are taken. */
    public function lease(string $key): Lease
    {
        $hwid = $this->device();
        $who = $key . "\n" . $hwid;
        $ask = !empty($this->seatAsks[$who]) ? array_pop($this->seatAsks[$who]) : self::nonce() . self::nonce();
        $settled = false; // whether the server's word on this checkout is known
        try {
            return $this->leaseOnce($key, $hwid, $ask, $settled);
        } finally {
            if (!$settled) {
                $this->seatAsks[$who][] = $ask;
            }
        }
    }

    private function leaseOnce(string $key, string $hwid, string $ask, bool &$settled): Lease
    {
        $n = self::nonce();
        [$status, $d] = $this->post('/api/v1/lease', $this->pinned(self::keyBody($key) + ['hwid' => $hwid, 'nonce' => $n, 'request_id' => $ask, 'platform' => substr(PHP_OS_FAMILY . ' ' . php_uname('r'), 0, 60)]));
        $error = isset($d['error']) && is_string($d['error']) ? $d['error'] : null;
        $settled = $status >= 400 && $status < 500 && $error !== null;
        if ($status === 409) {
            throw new SeatUnavailableException($error ?: 'All concurrent sessions are in use');
        }
        if ($status !== 200) {
            throw self::refusal($d, 'Could not take a seat');
        }
        $seats = is_array($d['seats'] ?? null) ? $d['seats'] : [];
        $this->signed($d, ['pylicense.lease.v1', $d['product_id'] ?? null, $hwid, $d['lease_id'] ?? null, $d['expires_at'] ?? null, $n, $seats['used'] ?? null, $seats['max'] ?? null], $n, 'Lease', true);
        $file = $this->answerKey($d)[1];
        if ($file !== null && (!is_int($seats['max'] ?? null) || $seats['max'] > $file['seats'])) {
            throw new SignatureException('The license server claims more seats than its file allows');
        }
        $this->checkProduct($d['product_id'] ?? null);
        $l = new Lease();
        $l->leaseId = self::part($d['lease_id']);
        $l->productId = self::part($d['product_id'] ?? null);
        $l->expiresAt = self::part($d['expires_at']);
        $l->interval = max(1, is_int($d['interval'] ?? null) ? $d['interval'] : 60);
        $l->seatsUsed = (int) ($seats['used'] ?? 0);
        $l->seatsMax = (int) ($seats['max'] ?? 0);
        $settled = true;
        $l->notAfter = $file !== null ? gmdate('Y-m-d\TH:i:s.000\Z', $file['expires_at']) : null;
        $l->expiresIn = self::secondsLeft($d);
        return $l;
    }

    // How long a seat has by the server's own clock: its signed end minus its signed
    // issued_at (both checked before this runs). A computer clock an hour off can't
    // end the seat at once. null when either is missing.
    private static function secondsLeft(array $d): ?int
    {
        $t = is_string($d['expires_at'] ?? null) ? strtotime($d['expires_at']) : false;
        return $t !== false && is_int($d['issued_at'] ?? null) ? $t - $d['issued_at'] : null;
    }

    /**
     * One heartbeat. "held" is a signed renewal, "lost" a refusal or a forged answer,
     * "unconfirmed" no answer (which never extends a seat by itself).
     * @return array{0:string,1:string|null,2:int|null,3?:int|null} state, the new end, the seconds
     *         left by the server's own clock, and (from a license server) until its file ends
     */
    public function heartbeat(string $leaseId): array
    {
        $n = self::nonce();
        try {
            [$status, $d] = $this->post('/api/v1/heartbeat', ['lease_id' => $leaseId, 'nonce' => $n]);
        } catch (LicenseException $e) {
            return ['unconfirmed', null, null];
        }
        if ($status === 429) {
            return ['unconfirmed', null, null];
        }
        if ($status !== 200) {
            // Only Licers' own refusal ends the seat: JSON with an error. A firewall's or
            // proxy's 403, empty or a page, says nothing about it (the signed end decides).
            return [is_string($d['error'] ?? null) && trim($d['error']) !== '' ? 'lost' : 'unconfirmed', null, null];
        }
        try {
            $this->signed($d, ['pylicense.heartbeat.v1', $leaseId, $d['expires_at'] ?? null, $n], $n, 'Heartbeat', true);
            $file = $this->answerKey($d)[1];
        } catch (LicenseException $e) {
            return ['lost', null, null];
        }
        $end = self::part($d['expires_at']);
        $left = self::secondsLeft($d);
        // From a license server: never past the end of its signed file (a date, on this clock).
        if ($file !== null) {
            $fileEnd = gmdate('Y-m-d\TH:i:s.000\Z', $file['expires_at']);
            if ($end === '' || strcmp($end, $fileEnd) > 0) {
                $end = $fileEnd;
            }
            $left = $left === null ? $file['expires_at'] - time() : min($left, $file['expires_at'] - time());
        }
        return $file === null ? ['held', $end, $left] : ['held', $end, $left, $file['expires_at'] - time()];
    }

    /** Free a seat. Errors are ignored: the seat ends by itself. */
    public function release(string $leaseId): void
    {
        try {
            $this->post('/api/v1/release', ['lease_id' => $leaseId]);
        } catch (LicenseException $e) {
            // best effort
        }
    }

    /** Take a seat and keep it: call keepAlive() in your loop. Freed by stop() or when the object goes away. */
    public function session(string $key): FloatingSession
    {
        return new FloatingSession($this, $this->lease($key));
    }

    // ---- updates ---------------------------------------------------------------------

    /**
     * Is there another release? The answer, also "no", is signed, so a fake server can't
     * hide one, and so is the file's SHA-256. downloadUrl and notes are NOT signed: check a
     * download with verifyDownload() before running it.
     */
    public function checkUpdate(string $key, string $currentVersion, string $channel = 'stable'): UpdateInfo
    {
        $n = self::nonce();
        // The device id too: the seller's device blocklist applies to updates.
        [$status, $d] = $this->post('/api/v1/update', $this->pinned(self::keyBody($key)) + ['current_version' => $currentVersion, 'channel' => $channel, 'nonce' => $n, 'hwid' => $this->device(),
            // A key locked to one OS is checked against this, also on a device only ever activated offline.
            'platform' => substr(PHP_OS_FAMILY . ' ' . php_uname('r'), 0, 60)]);
        if ($status !== 200) {
            throw self::refusal($d, 'Update check failed');
        }
        $size = $d['size'] ?? 0;
        if (!is_int($size) || !is_bool($d['update_available'] ?? null)) {
            throw new ProtocolException('Server sent a malformed update answer');
        }
        $this->signed($d, ['pylicense.update.v1', $d['product_id'] ?? null, $channel, $d['update_available'], $d['version'] ?? null, $d['filename'] ?? null, $size, $n], $n, 'Update check');
        $this->checkProduct($d['product_id'] ?? null);
        // Version 2 of the signature also covers the file's SHA-256.
        $sha = null;
        // Every Licers answer carries it: without it the file can't be checked.
        if (!isset($d['signature_v2']) || !is_string($d['signature_v2'])) {
            throw new SignatureException('The update answer has no file signature (signature_v2); it is not trusted');
        }
        {
            $sum = isset($d['sha256']) && is_string($d['sha256']) ? $d['sha256'] : '';
            $v2 = ['signature' => $d['signature_v2'], 'issued_at' => $d['issued_at_v2'] ?? null] + $d;
            $this->signed($v2, ['pylicense.update.v2', $d['product_id'] ?? null, $channel, $d['update_available'], $d['version'] ?? null, $d['filename'] ?? null, $size, $sum, $n], $n, 'Update check');
            $sha = preg_match('/^[0-9a-f]{64}$/', $sum) ? $sum : null;
        }
        $u = new UpdateInfo();
        $u->sha256 = $sha;
        $u->updateAvailable = $d['update_available'];
        $u->version = isset($d['version']) ? self::part($d['version']) : null;
        $u->channel = $channel;
        $u->productId = self::part($d['product_id'] ?? null);
        $u->filename = isset($d['filename']) ? self::part($d['filename']) : null;
        $u->size = $size;
        $u->downloadUrl = isset($d['download_url']) && is_string($d['download_url']) ? $d['download_url'] : null;
        $u->notes = isset($d['notes']) && is_string($d['notes']) ? $d['notes'] : null;
        $u->updatesEnded = ($d['updates_ended'] ?? null) === true;
        $u->updatesUntil = $u->updatesEnded && is_string($d['updates_until'] ?? null) ? $d['updates_until'] : null;
        return $u;
    }

    /**
     * Throws SignatureException unless the file at $path is exactly the release the seller
     * published: its SHA-256 must match the signed one. A release without one is refused.
     */
    public static function verifyDownload(UpdateInfo $update, string $path): void
    {
        if ($update->sha256 === null || $update->sha256 === '') {
            throw new SignatureException("This release has no signed SHA-256, so the download can't be checked");
        }
        $got = @hash_file('sha256', $path);
        if (!is_string($got) || !hash_equals($update->sha256, $got)) {
            throw new SignatureException('The downloaded file is not the release the seller published');
        }
    }

    // ---- offline files ------------------------------------------------------------------

    /** Where customers answer request codes and return files. */
    public const DEFAULT_ACTIVATE_URL = 'https://licers.com/activate';
    /** How far (seconds) the clock may go back from the latest time seen before offline files are refused. */
    public const CLOCK_ALLOWANCE = 86400;
    // A file "made in the future" by more than this means the clock is behind.
    private const ISSUE_SKEW = 600;

    /**
     * Verify a signed .lic file (a path, or its text) with no network: signature, product,
     * expiry, device and operating system. The expiry uses the local clock, which the
     * customer controls; the SDK remembers the latest time it has seen and refuses a clock
     * set back more than a day (clock_guard => false turns that off). Keep offline files
     * short-lived. product_id is required (2.0.0): without it a ConfigException is thrown
     * before the file is read, because one account key signs the files of all your products.
     * @param array{product_id:string,hwid?:string,clock_guard?:bool,state_dir?:string} $options
     */
    public static function verifyOffline(string $publicKey, string $tokenOrPath, array $options = []): OfflineLicense
    {
        self::requireProduct($options);
        return self::checkOffline(self::signedOffline($publicKey, self::readLicenseToken($tokenOrPath)), $options);
    }

    /** @param array<string,mixed> $options */
    private static function requireProduct(array $options): void
    {
        if (!isset($options['product_id']) || !is_string($options['product_id']) || $options['product_id'] === '') {
            throw new ConfigException("product_id is required: pass your product id (or product_id to the LicenseClient). One account key signs the offline files of all your products, so without it a file for another of your products would pass.");
        }
    }

    private static function readLicenseToken(string $tokenOrPath): string
    {
        $token = $tokenOrPath;
        if (strlen($token) < 4096 && strpos($token, "\n") === false && strpos($token, "\0") === false && @is_file($token)) {
            // A license file is a few hundred bytes: a huge one is refused before it is read.
            if ((int) @filesize($token) > 65536) {
                throw new SignatureException('License file is too large (64 KB at most)');
            }
            $token = (string) @file_get_contents($token, false, null, 0, 65537);
        }
        if (strlen($token) > 65536) {
            throw new SignatureException('License file is too large (64 KB at most)');
        }
        return trim($token);
    }

    /** @return array<string,mixed> */
    private static function signedOffline(string $publicKey, string $token): array
    {
        $pk = self::publicKey($publicKey);
        $parts = explode('.', $token);
        if (count($parts) !== 2 || $parts[0] === '' || !self::verify($pk, $parts[0], $parts[1])) {
            throw new SignatureException('Invalid or tampered license file');
        }
        return self::decodeObject($parts[0], 'license file', 'Invalid or tampered license file');
    }

    private static function refuse(string $message, string $reason): InvalidLicenseException
    {
        $e = new InvalidLicenseException($message);
        $e->reason = $reason;
        return $e;
    }

    /**
     * @param array<string,mixed> $d
     * @param array<string,mixed> $options
     */
    private static function checkOffline(array $d, array $options): OfflineLicense
    {
        if (self::part($d['product_id'] ?? null) !== (string) $options['product_id']) {
            throw new ProductMismatchException('This license file is for a different product.');
        }
        $dir = $options['state_dir'] ?? null;
        $state = self::offlineState($dir);
        $grant = isset($d['grant_id']) && is_string($d['grant_id']) ? $d['grant_id'] : null;
        if ($grant !== null && in_array($grant, $state['returned'], true)) {
            throw self::refuse('This license file was returned on this computer', 'returned');
        }
        $now = time();
        $guard = ($options['clock_guard'] ?? true) !== false;
        $issued = isset($d['issued_at']) && (is_int($d['issued_at']) || is_float($d['issued_at'])) ? (int) $d['issued_at'] : 0;
        if ($guard) {
            if ($issued !== 0 && $now < $issued - self::ISSUE_SKEW) {
                throw self::refuse("This computer's clock is behind the license file's issue time. Set the correct date and time.", 'clock_behind');
            }
            if ($state['seen'] !== 0 && $now < $state['seen'] - self::CLOCK_ALLOWANCE) {
                throw self::refuse("This computer's clock was set back. Set the correct date and time.", 'clock_set_back');
            }
        }
        $exp = $d['expires_at'] ?? null;
        if ($exp !== null && $exp !== 0 && $exp !== 0.0) {
            if (!is_int($exp) && !is_float($exp)) {
                throw new InvalidLicenseException('License file has an unreadable expiry');
            }
            if ($now > $exp) {
                // Check-in: the file ended but the key goes on, so a renewal gets a new one.
                $keyEnd = $d['key_expires_at'] ?? null;
                $keyGoesOn = $keyEnd === null || ((is_int($keyEnd) || is_float($keyEnd)) && $now < $keyEnd);
                if (($d['renewable'] ?? null) === true && $keyGoesOn) {
                    throw self::refuse('This license file needs renewing. Make a renewal code in the app and enter it at the activate page.', 'renewal_due');
                }
                throw new InvalidLicenseException('License file has expired');
            }
        }
        if (!empty($d['hwid']) && $d['hwid'] !== ($options['hwid'] ?? Device::id())) {
            throw new InvalidLicenseException('License file is not valid for this machine');
        }
        if (!empty($d['os_lock']) && $d['os_lock'] !== Device::os()) {
            throw new InvalidLicenseException('License file is not valid on this operating system');
        }
        // Remember the latest time seen (at most once an hour, to spare the disk).
        if ($guard && ($state['seen'] === 0 || $now > $state['seen'] + 3600)) {
            self::updateOfflineState($dir, static function (array $s) use ($now): array {
                if ($now > $s['seen']) {
                    $s['seen'] = $now;
                }
                return $s;
            });
        }
        $l = new OfflineLicense();
        $l->key = self::part($d['key'] ?? null);
        $l->productId = self::part($d['product_id'] ?? null);
        $l->customer = isset($d['customer']) ? self::part($d['customer']) : null;
        $l->expiresAt = $exp === null || $exp === 0 || $exp === 0.0 ? null : (int) $exp;
        $l->hwid = !empty($d['hwid']) ? (string) $d['hwid'] : null;
        $l->osLock = !empty($d['os_lock']) ? (string) $d['os_lock'] : null;
        $l->features = is_array($d['features'] ?? null) ? $d['features'] : [];
        $l->licenseId = isset($d['license_id']) && is_string($d['license_id']) ? $d['license_id'] : null;
        $l->keyHint = isset($d['key_hint']) && is_string($d['key_hint']) ? $d['key_hint'] : null;
        $l->issuedAt = $issued !== 0 ? $issued : null;
        $l->grantId = $grant;
        $l->nonce = isset($d['nonce']) && is_string($d['nonce']) ? $d['nonce'] : null;
        $l->activateBy = isset($d['activate_by']) && (is_int($d['activate_by']) || is_float($d['activate_by'])) ? (int) $d['activate_by'] : null;
        $l->renewable = ($d['renewable'] ?? null) === true;
        $l->keyExpiresAt = isset($d['key_expires_at']) && (is_int($d['key_expires_at']) || is_float($d['key_expires_at'])) ? (int) $d['key_expires_at'] : null;
        $l->credits = self::fileCredits($d);
        $l->raw = $d;
        return $l;
    }

    // What this machine remembers, in offline_state.json next to the device id: the latest
    // time seen, open requests and returned files.
    private static function offlineStateFile(?string $dir): string
    {
        return rtrim($dir !== null && $dir !== '' ? $dir : Device::dataDir(), '/\\') . '/offline_state.json';
    }

    /** @return array{seen:int,pending:array<string,int>,returned:list<string>,credits_used:array<string,int>,return_code:string|null} */
    private static function offlineState(?string $dir): array
    {
        $raw = @file_get_contents(self::offlineStateFile($dir));
        $j = is_string($raw) ? json_decode($raw, true) : null;
        $s = ['seen' => 0, 'pending' => [], 'returned' => [], 'credits_used' => [], 'return_code' => null];
        if (!is_array($j)) {
            return $s;
        }
        $s['seen'] = isset($j['seen']) && is_int($j['seen']) ? $j['seen'] : 0;
        foreach (is_array($j['pending'] ?? null) ? $j['pending'] : [] as $n => $at) {
            if (is_string($n) && is_int($at)) {
                $s['pending'][$n] = $at;
            }
        }
        foreach (is_array($j['returned'] ?? null) ? $j['returned'] : [] as $g) {
            if (is_string($g)) {
                $s['returned'][] = $g;
            }
        }
        // The last return's code, until a new file is activated.
        $s['return_code'] = is_string($j['return_code'] ?? null) ? $j['return_code'] : null;
        // Offline credits used, per version of a file ("grant:issued_at").
        foreach (is_array($j['credits_used'] ?? null) ? $j['credits_used'] : [] as $k => $n) {
            if (is_int($n)) {
                $s['credits_used'][(string) $k] = $n;
            }
        }
        return $s;
    }

    // Read, change and write in one go (written whole, then moved into place), under a
    // lock: copies of the app running together each read the same count and the last
    // write won, so credits the others spent were never counted.
    private static function updateOfflineState(?string $dir, callable $change): bool
    {
        $file = self::offlineStateFile($dir);
        $parent = dirname($file);
        if (!is_dir($parent) && !@mkdir($parent, 0700, true) && !is_dir($parent)) {
            return false;
        }
        $lock = @fopen($file . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) {
            return false;
        }
        try {
            return self::writeOfflineState($file, $change(self::offlineState($dir)));
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private static function writeOfflineState(string $file, array $s): bool
    {
        $tmp = $file . '.' . getmypid() . '.' . bin2hex(random_bytes(4));
        $out = ['seen' => $s['seen'], 'pending' => (object) $s['pending'], 'returned' => array_values($s['returned']), 'credits_used' => (object) ($s['credits_used'] ?? []), 'return_code' => $s['return_code'] ?? null];
        if (@file_put_contents($tmp, json_encode($out)) === false) {
            return false;
        }
        @chmod($tmp, 0600);
        return self::replaceFile($tmp, $file);
    }

    // $tmp takes the place of $file; false when it can't ($tmp is gone then). Windows
    // refuses to replace a file another copy is reading at that moment: wait for the
    // read to end (2 s at most).
    private static function replaceFile(string $tmp, string $file): bool
    {
        for ($i = 0; !@rename($tmp, $file); $i++) {
            if (PHP_OS_FAMILY !== 'Windows' || $i >= 200) {
                @unlink($tmp);
                return false;
            }
            usleep(10000);
        }
        return true;
    }

    private static function codeUrl(?string $base, string $part, string $code): string
    {
        return rtrim($base !== null && $base !== '' ? $base : self::DEFAULT_ACTIVATE_URL, '/') . '#' . $part . '=' . $code;
    }

    /** @param array<string,mixed> $body */
    private static function makeCode(string $prefix, array $body): string
    {
        return $prefix . rtrim(strtr(base64_encode((string) json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)), '+/', '-_'), '=');
    }

    // Remembered so only the answer to this request is taken (the newest 20, for 30
    // days: a request may wait a while before someone answers it).
    private static function addPending(?string $dir, string $nonce, int $now): bool
    {
        return self::updateOfflineState($dir, static function (array $s) use ($nonce, $now): array {
            $s['pending'][$nonce] = $now;
            $s['pending'] = array_filter($s['pending'], static function (int $t) use ($now): bool { return $t > $now - 30 * 86400; });
            arsort($s['pending']);
            $s['pending'] = array_slice($s['pending'], 0, 20, true);
            return $s;
        });
    }

    // Offline credits are counted per version of a file (a renewal is a new version).
    /** @param array<string,mixed> $d */
    private static function creditKey(array $d): string
    {
        $issued = isset($d['issued_at']) && (is_int($d['issued_at']) || is_float($d['issued_at'])) ? (int) $d['issued_at'] : 0;
        return (string) ($d['grant_id'] ?? '') . ':' . $issued;
    }

    /** @param array<string,mixed> $d */
    private static function fileCredits(array $d): ?int
    {
        return isset($d['credits']) && is_int($d['credits']) && $d['credits'] >= 0 ? $d['credits'] : null;
    }

    /**
     * In a renewal or return code: the credits used from this file, and which version it is.
     * @param array<string,mixed> $body
     * @param array<string,mixed> $d
     * @param array<string,mixed> $state
     * @return array<string,mixed>
     */
    private static function creditReport(array $body, array $d, array $state): array
    {
        if (self::fileCredits($d) === null) {
            return $body;
        }
        $body['u'] = $state['credits_used'][self::creditKey($d)] ?? 0;
        $body['i'] = isset($d['issued_at']) && (is_int($d['issued_at']) || is_float($d['issued_at'])) ? (int) $d['issued_at'] : 0;
        return $body;
    }

    /**
     * @param array<string,mixed> $s
     * @return array<string,mixed>
     */
    private static function dropCounts(array $s, string $grant): array
    {
        foreach (array_keys($s['credits_used']) as $k) {
            if (strncmp((string) $k, $grant . ':', strlen($grant) + 1) === 0) {
                unset($s['credits_used'][$k]);
            }
        }
        return $s;
    }

    /**
     * Offline credits: spend $amount of the usage credits the file carries (the .lic text or
     * a path to it), with no network. The file passes every check of verifyOffline() first.
     * Throws UsageExceededException when they would run past what the file carries (nothing
     * spent), and InvalidLicenseException reason "no_offline_credits" for a file without
     * credits. $amount 0 only reads the count. The key's balance took the file's credits when
     * it was made or renewed; what the app doesn't use stays spent. If the count can't be saved, nothing is spent.
     * @param array{product_id?:string,hwid?:string,clock_guard?:bool,state_dir?:string} $options
     */
    public static function useOfflineCredits(string $publicKey, string $tokenOrPath, int $amount = 1, array $options = []): OfflineCredits
    {
        if ($amount < 0 || $amount > 1000000) {
            throw new ConfigException('amount must be a whole number from 0 to 1000000');
        }
        $l = self::verifyOffline($publicKey, $tokenOrPath, $options);
        if ($l->credits === null || $l->grantId === null) {
            throw self::refuse('This license file carries no usage credits.', 'no_offline_credits');
        }
        $credits = $l->credits;
        $grant = $l->grantId;
        $k = self::creditKey($l->raw);
        $dir = $options['state_dir'] ?? null;
        $used = self::offlineState($dir)['credits_used'][$k] ?? 0;
        if ($amount === 0) {
            return new OfflineCredits($used, max(0, $credits - $used), $credits);
        }
        $over = false;
        $saved = self::updateOfflineState($dir, static function (array $s) use ($k, $amount, $credits, $grant, &$used, &$over): array {
            $used = $s['credits_used'][$k] ?? 0;
            if ($used + $amount > $credits) {
                $over = true;
                return $s;
            }
            $used += $amount;
            $s = self::dropCounts($s, $grant); // older versions of this file are settled
            $s['credits_used'][$k] = $used;
            return $s;
        });
        if ($over) {
            throw new UsageExceededException("This license file's usage credits are used up ($used of $credits). Renew it for more.",
                ['used' => $used, 'limit' => $credits, 'remaining' => max(0, $credits - $used)]);
        }
        if (!$saved) {
            throw new ConfigException('The credits could not be counted in ' . dirname(self::offlineStateFile($dir)) . ': set LICERS_HWID_DIR to a folder the app can write.');
        }
        return new OfflineCredits($used, $credits - $used, $credits);
    }

    /**
     * Check-in: a renewal code made from the machine's current file (the .lic text or a path
     * to it), for any connected phone or computer (or show ->url as a QR code). The answer is
     * a new file for this machine, taken with activateOffline() like a first answer; it
     * replaces the old one. Works before the file ends and up to 30 days after, while the key
     * is still good. The code holds no license key.
     * @param array{app_version?:string,activate_url?:string,state_dir?:string} $options
     */
    public static function createOfflineRenewal(string $publicKey, string $tokenOrPath, array $options = []): OfflineCode
    {
        $d = self::signedOffline($publicKey, self::readLicenseToken($tokenOrPath));
        $grant = isset($d['grant_id']) && is_string($d['grant_id']) ? $d['grant_id'] : null;
        $lid = isset($d['license_id']) && is_string($d['license_id']) && $d['license_id'] !== '' ? $d['license_id'] : null;
        if ($grant === null || $lid === null) {
            throw self::refuse("This license file can't be renewed with a code: make a new request code.", 'not_renewable');
        }
        $dir = $options['state_dir'] ?? null;
        $state = self::offlineState($dir);
        if (in_array($grant, $state['returned'], true)) {
            throw self::refuse('This license file was returned on this computer', 'returned');
        }
        $nonce = rtrim(strtr(base64_encode(random_bytes(16)), '+/', '-_'), '=');
        $now = time();
        $body = self::creditReport(['g' => $grant, 'l' => $lid, 'h' => !empty($d['hwid']) ? (string) $d['hwid'] : null, 'n' => $nonce, 't' => $now], $d, $state);
        if (!empty($options['app_version'])) {
            $body['av'] = substr((string) $options['app_version'], 0, 50);
        }
        if (!self::addPending($dir, $nonce, $now)) {
            throw new ConfigException('The renewal could not be saved in ' . dirname(self::offlineStateFile($dir)) . ': set LICERS_HWID_DIR to a folder the app can write.');
        }
        $code = self::makeCode('LCN1.', $body);
        return new OfflineCode($code, self::codeUrl($options['activate_url'] ?? null, 'n', $code), $nonce);
    }

    /**
     * Air-gapped activation, step 1, on the offline machine: a request code to carry to any
     * connected phone or computer (or show ->url as a QR code). The code holds the license
     * key, so treat it like the key. Take the answer with activateOffline().
     * @param array{product_id?:string,hwid?:string,device_name?:string,app_version?:string,activate_url?:string,state_dir?:string} $options
     */
    public static function createOfflineRequest(string $key, array $options = []): OfflineCode
    {
        $k = trim($key);
        if ($k === '') {
            throw new ConfigException('key is required');
        }
        $nonce = rtrim(strtr(base64_encode(random_bytes(16)), '+/', '-_'), '=');
        $now = time();
        $body = ['k' => $k, 'h' => (string) ($options['hwid'] ?? Device::id()), 'os' => substr(PHP_OS_FAMILY . ' ' . php_uname('r'), 0, 60), 'n' => $nonce, 't' => $now];
        if (!empty($options['product_id'])) {
            $body['p'] = (string) $options['product_id'];
        }
        if (!empty($options['app_version'])) {
            $body['av'] = substr((string) $options['app_version'], 0, 50);
        }
        $name = trim((string) ($options['device_name'] ?? php_uname('n')));
        $name = function_exists('mb_substr') ? mb_substr($name, 0, 100) : substr($name, 0, 100);
        if ($name !== '') {
            $body['dn'] = $name;
        }
        $dir = $options['state_dir'] ?? null;
        if (!self::addPending($dir, $nonce, $now)) {
            throw new ConfigException('The request could not be saved in ' . dirname(self::offlineStateFile($dir)) . ': set LICERS_HWID_DIR to a folder the app can write.');
        }
        $code = self::makeCode('LCR1.', $body);
        return new OfflineCode($code, self::codeUrl($options['activate_url'] ?? null, 'r', $code), $nonce);
    }

    /**
     * Air-gapped activation, step 2: take the answer (the .lic text or a path to it). It
     * must answer a request this machine made, within its 7 days, and pass every check of
     * verifyOffline(). Saved to $savePath (folders made if needed); the request is used up,
     * so the same answer is not taken twice.
     * @param array{product_id?:string,hwid?:string,clock_guard?:bool,state_dir?:string} $options
     */
    public static function activateOffline(string $publicKey, string $response, string $savePath, array $options = []): OfflineLicense
    {
        if ($savePath === '') {
            throw new ConfigException('savePath is required: where the app keeps its license file');
        }
        self::requireProduct($options);
        $token = self::readLicenseToken($response);
        $l = self::checkOffline(self::signedOffline($publicKey, $token), $options);
        $dir = $options['state_dir'] ?? null;
        $nonce = $l->nonce;
        $notRequested = "This license file doesn't answer a request made on this computer (or it was already used). Make a new request code.";
        if ($nonce === null || !array_key_exists($nonce, self::offlineState($dir)['pending'])) {
            throw self::refuse($notRequested, 'not_requested');
        }
        if ($l->activateBy !== null && time() > $l->activateBy) {
            throw self::refuse('This license file had to be put on the computer within 7 days of being made. Make a new request code.', 'activation_window');
        }
        $parent = dirname($savePath);
        if (!is_dir($parent) && !@mkdir($parent, 0700, true) && !is_dir($parent)) {
            throw new ConfigException('The license file could not be saved in ' . $parent);
        }
        $tmp = $savePath . '.' . getmypid() . '.' . bin2hex(random_bytes(4)) . '.tmp';
        if (@file_put_contents($tmp, $token . "\n") !== strlen($token) + 1) {
            @unlink($tmp);
            throw new ConfigException('The license file could not be saved to ' . $savePath);
        }
        @chmod($tmp, 0600);
        // The request is taken under the state's lock before the file goes in: of two
        // copies of the app with the same answer, one gets it. A file that can't be put
        // in place gives the request back.
        $took = null;
        $saved = self::updateOfflineState($dir, static function (array $s) use ($nonce, &$took): array {
            $took = $s['pending'][$nonce] ?? null;
            unset($s['pending'][$nonce]);
            if ($took !== null) {
                $s['return_code'] = null;
            }
            return $s;
        });
        if (!$saved || $took === null) {
            @unlink($tmp);
            if ($saved) {
                throw self::refuse($notRequested, 'not_requested');
            }
            throw new ConfigException('The answer could not be recorded in ' . dirname(self::offlineStateFile($dir)) . ': set LICERS_HWID_DIR to a folder the app can write.');
        }
        if (!self::replaceFile($tmp, $savePath)) {
            self::updateOfflineState($dir, static function (array $s) use ($nonce, $took): array {
                $s['pending'][$nonce] = $took;
                return $s;
            });
            throw new ConfigException('The license file could not be saved to ' . $savePath);
        }
        return $l;
    }

    /** @return array{0:array<string,mixed>,1:string,2:array<string,mixed>} the file's content, its id, and the start of its code */
    private static function returnable(string $publicKey, string $path): array
    {
        if (!@is_file($path)) {
            throw new ConfigException('Pass the path of the license file to return: it is deleted.');
        }
        $d = self::signedOffline($publicKey, self::readLicenseToken($path));
        $grant = isset($d['grant_id']) && is_string($d['grant_id']) ? $d['grant_id'] : null;
        $lid = isset($d['license_id']) && is_string($d['license_id']) && $d['license_id'] !== '' ? $d['license_id'] : null;
        if ($grant === null || $lid === null) {
            throw self::refuse('This license file is older than return codes: ask the seller to free its place.', 'no_return');
        }
        return [$d, $grant, ['g' => $grant, 'l' => $lid, 'h' => !empty($d['hwid']) ? (string) $d['hwid'] : null, 't' => time()]];
    }

    /**
     * Ask first whether the file may be given back. Nothing changes on this machine: the
     * activate page answers the code. Refused (the seller's rules, or the key's limit): the
     * customer keeps the file. Promised (for 7 days): call returnOffline().
     * @param array{activate_url?:string,state_dir?:string} $options
     */
    public static function createOfflineReturnCheck(string $publicKey, string $path, array $options = []): OfflineCode
    {
        [$d, , $body] = self::returnable($publicKey, $path);
        $code = self::makeCode('LCQ1.', self::creditReport($body, $d, self::offlineState($options['state_dir'] ?? null)));
        return new OfflineCode($code, self::codeUrl($options['activate_url'] ?? null, 'x', $code));
    }

    /**
     * The code of the last returnOffline() on this machine, or null: show it again when the
     * app was closed before the customer wrote it down. Kept until a new offline file is
     * activated here.
     * @param array{activate_url?:string,state_dir?:string} $options
     */
    public static function pendingOfflineReturn(array $options = []): ?OfflineCode
    {
        $code = self::offlineState($options['state_dir'] ?? null)['return_code'];
        return $code !== null && strncmp($code, 'LCX1.', 5) === 0 ? new OfflineCode($code, self::codeUrl($options['activate_url'] ?? null, 'x', $code)) : null;
    }

    /**
     * Give an offline file back: the file is deleted and this machine won't take it again;
     * carry the return code to the activate page to free its device place for another
     * computer. Works for files made since return codes came in (they carry a grant id).
     * The signature is checked first, so a stray file is never deleted by mistake. A file
     * that can't be deleted (in use, no permission) is refused on this machine all the same,
     * so the code is still given, and kept (pendingOfflineReturn()). The seller's rules can
     * refuse a return: ask first with createOfflineReturnCheck().
     * @param array{activate_url?:string,state_dir?:string} $options
     */
    public static function returnOffline(string $publicKey, string $path, array $options = []): OfflineCode
    {
        [$d, $grant, $ret] = self::returnable($publicKey, $path);
        $dir = $options['state_dir'] ?? null;
        $code = '';
        $saved = self::updateOfflineState($dir, static function (array $s) use ($grant, $d, $ret, &$code): array {
            // Counted under the lock: credits another copy spends right now are in it, or refused after it.
            $code = self::makeCode('LCX1.', self::creditReport($ret, $d, $s));
            $s['return_code'] = $code;
            $s = self::dropCounts($s, $grant);
            $s['returned'] = array_slice(array_merge([$grant], array_values(array_filter($s['returned'], static function (string $g) use ($grant): bool { return $g !== $grant; }))), 0, 200);
            return $s;
        });
        if (!$saved) {
            throw new ConfigException('The return could not be saved in ' . dirname(self::offlineStateFile($dir)) . ': set LICERS_HWID_DIR to a folder the app can write.');
        }
        // From here this machine refuses the file, deleted or not: the customer must get the code.
        @unlink($path);
        return new OfflineCode($code, self::codeUrl($options['activate_url'] ?? null, 'x', $code));
    }

    /** This client's page for request and return codes (the API address + /activate). */
    public function activateUrl(): string
    {
        return rtrim($this->apiUrl, '/') . '/activate';
    }

    /**
     * createOfflineRequest() with this client's product, app version, device and activate page.
     * @param array{device_name?:string,state_dir?:string} $options
     */
    public function offlineRequest(string $key, array $options = []): OfflineCode
    {
        return self::createOfflineRequest($key, $options + array_filter([
            'product_id' => $this->productId, 'app_version' => $this->appVersion, 'hwid' => $this->device(), 'activate_url' => $this->activateUrl(),
        ], static function ($v): bool { return $v !== null && $v !== ''; }));
    }

    /**
     * createOfflineRenewal() for the saved file at $path, with this client's key, app version
     * and activate page. Take the answer with activateOffline(): it replaces the file.
     * @param array{state_dir?:string} $options
     */
    public function offlineRenewal(string $path, array $options = []): OfflineCode
    {
        return self::createOfflineRenewal(base64_encode($this->pk), $path, $options + array_filter([
            'app_version' => $this->appVersion, 'activate_url' => $this->activateUrl(),
        ], static function ($v): bool { return $v !== null && $v !== ''; }));
    }

    /**
     * useOfflineCredits() for the saved file at $path, with this client's key, product and device.
     * @param array{hwid?:string,clock_guard?:bool,state_dir?:string,product_id?:string} $options
     */
    public function offlineCredits(string $path, int $amount = 1, array $options = []): OfflineCredits
    {
        if (($options['product_id'] ?? '') === '') {
            unset($options['product_id']);   // the client's product fills it
        }
        return self::useOfflineCredits(base64_encode($this->pk), $path, $amount, $options + array_filter([
            'product_id' => $this->productId, 'hwid' => $this->device(),
        ], static function ($v): bool { return $v !== null && $v !== ''; }));
    }

    // ---- sign in instead of a key ------------------------------------------------------

    /**
     * Start signing in with email instead of a key: show $s->code, send the customer to
     * $s->url, then $s->check() (on each page view) or $s->wait() (in a script) for the
     * token. Needs the product_id option, and the product must allow it (Products page,
     * "Sign in with email"). Keep the token and pass it wherever a key goes; when it
     * stops working, calls throw SignedOutException (or validate() gives signedOut).
     */
    public function startSignIn(): SignIn
    {
        if ($this->productId === null || $this->productId === '') {
            throw new ConfigException('product_id is required to sign in: set it in the options');
        }
        $hwid = $this->device();
        [$status, $d] = $this->post('/api/v1/signin/start', [
            'product_id' => $this->productId, 'hwid' => substr($hwid, 0, 256),
            'device_name' => substr((string) (strncmp($hwid, 'site:', 5) === 0 ? substr($hwid, 5) : php_uname('n')), 0, 120),
            'platform' => substr(PHP_OS_FAMILY . ' ' . php_uname('r'), 0, 60),
        ]);
        if ($status !== 200) {
            throw new SignInException(isset($d['error']) && is_string($d['error']) ? $d['error'] : 'Could not start signing in', $status);
        }
        foreach (['code', 'url', 'poll'] as $f) {
            if (!isset($d[$f]) || !is_string($d[$f])) {
                throw new ProtocolException('The sign-in answer is missing ' . $f);
            }
        }
        $s = $this->resumeSignIn($d['poll']);
        $s->code = $d['code'];
        $s->url = $d['url'];
        $s->expiresIn = is_int($d['expires_in'] ?? null) ? $d['expires_in'] : 600;
        $s->interval = max(1, is_int($d['interval'] ?? null) ? $d['interval'] : 5);
        return $s;
    }

    /** Pick a sign-in up again in a later request, from the $poll you kept in the session. */
    public function resumeSignIn(string $poll): SignIn
    {
        return new SignIn(function (string $path, array $body): array { return $this->post($path, $body); }, $poll);
    }

    /** End a sign-in on the server. Forget the token yourself too. */
    public function signOut(string $token): void
    {
        [$status, $d] = $this->post('/api/v1/signout', ['token' => $token]);
        // Only a confirmed sign-out counts (a refusal is not reported as done).
        if ($status !== 200 || ($d['status'] ?? null) !== 'signed_out') {
            throw new SignInException(isset($d['error']) && is_string($d['error']) ? $d['error'] : 'The server did not confirm the sign-out', $status);
        }
    }

    // ---- inside ---------------------------------------------------------------------------

    /**
     * A sign-in token ("lst_...") goes in "token", a license key in "key".
     * @return array<string,string>
     */
    private static function keyBody(string $key): array
    {
        return strncmp($key, 'lst_', 4) === 0 ? ['token' => $key] : ['key' => $key];
    }

    /**
     * @param array<string,mixed> $body
     * @return array<string,mixed>
     */
    private function pinned(array $body): array
    {
        if ($this->productId !== null) {
            $body['product_id'] = $this->productId;
        }
        return $body;
    }

    /** @param array<string,mixed> $d */
    private static function refusal(array $d, string $fallback): InvalidLicenseException
    {
        $msg = isset($d['error']) && is_string($d['error']) ? $d['error'] : $fallback;
        if (($d['signed_out'] ?? null) === true) {
            return new SignedOutException($msg);
        }
        $e = new InvalidLicenseException($msg);
        // The server's reason, when it gave one (not_in_beta, os_locked, not_activated...).
        $e->reason = isset($d['code']) && is_string($d['code']) ? $d['code'] : null;
        return $e;
    }

    /**
     * The key that must have signed this answer, and the local license server's file if
     * one sent it. The file is signed by YOUR account key and names the server's key and
     * what it may hand out: entitlements, end date and seats come from it, never from
     * the server's answer (sdks/server/FORMAT.md).
     * @param array<string,mixed> $d
     * @return array{0:string,1:array<string,mixed>|null}
     */
    private function answerKey(array $d, bool $fromServer = true): array
    {
        if (!isset($d['server_file'])) {
            return [$this->pk, null];
        }
        // A license server's key counts only with local_server, and only for what a
        // license server does: validate, lease and heartbeat.
        if (!$this->localServer) {
            throw new SignatureException("This answer came from a license server, but this client is not set up for one (local_server => true)");
        }
        if (!$fromServer) {
            throw new SignatureException('A license server cannot answer this: usage credits, remote variables and updates come from Licers itself');
        }
        $text = is_string($d['server_file']) ? $d['server_file'] : '';
        $f = $this->serverFiles[$text] ?? null;
        if ($f === null) {
            $parts = explode('.', $text);
            if (count($parts) !== 3 || $parts[0] !== 'LSRV1') {
                throw new SignatureException('The license server sent an unreadable server file');
            }
            $url = static function (string $s) { return base64_decode(strtr($s, '-_', '+/'), true); };
            $sig = $url($parts[2]);
            if (!is_string($sig) || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES || !sodium_crypto_sign_verify_detached($sig, 'licers.server.v1|' . $parts[1], $this->pk)) {
                throw new SignatureException("The license server's file is not signed by this app's seller");
            }
            $j = json_decode((string) $url($parts[1]), true, 32, JSON_BIGINT_AS_STRING);
            if (!is_array($j) || ($j['v'] ?? null) !== 1 || !is_int($j['seats'] ?? null) || $j['seats'] < 1 || !is_string($j['product_id'] ?? null) || $j['product_id'] === '' || !is_int($j['expires_at'] ?? null) || !is_string($j['server_pub'] ?? null)) {
                throw new SignatureException("The license server's file is damaged");
            }
            $key = base64_decode($j['server_pub'], true);
            if (!is_string($key) || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                throw new SignatureException("The license server's file names an unusable key");
            }
            $f = ['product_id' => self::part($j['product_id'] ?? null), 'seats' => $j['seats'], 'expires_at' => $j['expires_at'],
                'features' => is_array($j['features'] ?? null) ? $j['features'] : [], 'key' => $key];
            if (count($this->serverFiles) > 16) {
                $this->serverFiles = [];
            }
            $this->serverFiles[$text] = $f;
        }
        if ($f['expires_at'] <= time()) {
            throw new InvalidLicenseException("The license server's license ended on " . gmdate('Y-m-d', $f['expires_at']) . '. Its administrator needs a new server file.');
        }
        $claimed = array_key_exists('product_id', $d) ? self::part($d['product_id']) : $f['product_id'];
        if ($claimed !== $f['product_id']) {
            throw new SignatureException('The license server answered for another product than its file');
        }
        return [$f['key'], $f];
    }

    private function device(): string
    {
        return $this->hwid !== null && $this->hwid !== '' ? $this->hwid : Device::id();
    }

    /** @param mixed $actual */
    private function checkProduct($actual): void
    {
        if ($this->productId !== null && self::part($actual) !== $this->productId) {
            throw new ProductMismatchException('This license is for a different product. Expected ' . $this->productId . ', got ' . (self::part($actual) ?: 'none') . '.');
        }
    }

    /**
     * @param array<string,mixed> $d
     * @param array<int,mixed> $parts
     */
    private function signed(array $d, array $parts, string $n, string $what, bool $fromServer = false): void
    {
        if (!isset($d['signature']) || !is_string($d['signature'])) {
            throw new SignatureException($what . ' response was not signed — refusing to trust it');
        }
        if (!isset($d['issued_at']) || !is_int($d['issued_at'])) {
            throw new SignatureException($what . ' response has no usable timestamp');
        }
        $parts[] = $d['issued_at'];
        if (!self::verify($this->answerKey($d, $fromServer)[0], implode('|', array_map([self::class, 'part'], $parts)), $d['signature'])) {
            throw new SignatureException($what . ' signature verification failed — response may be forged');
        }
        if (($d['nonce'] ?? null) !== $n) {
            throw new SignatureException($what . ' nonce mismatch — possible replay');
        }
    }

    /**
     * @param array<string,mixed> $body
     * @return array{0:int,1:array<string,mixed>}
     */
    private function post(string $path, array $body): array
    {
        $json = json_encode($body, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        $headers = ['Content-Type: application/json', 'Accept: application/json', 'User-Agent: licers-php/' . self::VERSION];
        $got = ($this->transport ?? [self::class, 'send'])($this->apiUrl . $path, (string) $json, $headers, $this->timeout);
        [$status, $text] = $got;
        // Throttled is not refused, on every call (usage, variables, updates too):
        // a busy server must not tell a paying customer the key is invalid.
        if ($status === 429) {
            $after = isset($got[2]) && preg_match('/^\s*(\d{1,9})\s*$/', (string) $got[2], $m) && (int) $m[1] > 0 ? (int) $m[1] : null;
            // The seller's quota text, when that is the reason, is kept.
            $q = json_decode((string) $text, true, 8);
            if (is_array($q) && ($q['code'] ?? null) === 'quota_exceeded' && is_string($q['error'] ?? null) && trim($q['error']) !== '') {
                throw new RateLimitedException(preg_match('/^.{0,500}/us', $q['error'], $m) ? $m[0] : substr($q['error'], 0, 500), 'quota_exceeded', $after);
            }
            throw new RateLimitedException('The license server asked to slow down (HTTP 429). Try again in a minute.', null, $after);
        }
        if ($status >= 500) {
            throw new ServerException('The license server had an error (HTTP ' . $status . ')');
        }
        if ($status >= 300 && $status < 400) {
            throw new ProtocolException('The license server answered with a redirect (HTTP ' . $status . '), which is never followed. Check api_url.');
        }
        // A 200 always carries a body: an empty one is a cut-off answer, not a verdict.
        if (trim($text) === '') {
            if ($status === 200) {
                throw new ProtocolException('The license server sent an empty answer (HTTP 200)');
            }
            return [$status, []];
        }
        $d = json_decode($text, true, 32, JSON_BIGINT_AS_STRING);
        if (!is_array($d) || ltrim($text)[0] !== '{') {
            throw new ProtocolException('Server sent a response that is not JSON (HTTP ' . $status . ') — a proxy may be intercepting the connection');
        }
        return [$status, $d];
    }

    /**
     * Redirects are never followed: the body carries the license key.
     * @param string[] $headers
     * @return array{0:int,1:string}
     */
    private static function send(string $url, string $json, array $headers, float $timeout): array
    {
        if (function_exists('curl_init')) {
            $c = curl_init($url);
            $text = '';
            $after = null;
            curl_setopt_array($c, [
                CURLOPT_POST => true, CURLOPT_POSTFIELDS => $json, CURLOPT_HTTPHEADER => array_merge($headers, ['Expect:']), CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_CONNECTTIMEOUT_MS => (int) ($timeout * 1000), CURLOPT_TIMEOUT_MS => (int) ($timeout * 1000), CURLOPT_NOSIGNAL => true, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
                CURLOPT_HEADERFUNCTION => static function ($_, $line) use (&$after) { if (stripos($line, 'Retry-After:') === 0) { $after = trim(substr($line, 12)); } return strlen($line); },
                CURLOPT_WRITEFUNCTION => static function ($_, $chunk) use (&$text) { $text .= $chunk; return strlen($text) > self::MAX_ANSWER ? 0 : strlen($chunk); },
            ]);
            $ok = curl_exec($c);
            $error = curl_error($c);
            $status = (int) curl_getinfo($c, CURLINFO_RESPONSE_CODE);
            if (strlen($text) > self::MAX_ANSWER) {
                throw new ProtocolException("The license server's answer is too large");
            }
            if ($ok === false || $status === 0) {
                throw new NetworkException('Could not reach the license server: ' . ($error ?: 'no answer'));
            }
            return [$status, $text, $after];
        }
        $ctx = stream_context_create(['http' => ['method' => 'POST', 'header' => implode("\r\n", $headers), 'content' => $json, 'timeout' => $timeout, 'follow_location' => 0, 'ignore_errors' => true, 'protocol_version' => 1.1], 'ssl' => ['verify_peer' => true, 'verify_peer_name' => true]]);
        $end = microtime(true) + $timeout;
        $h = @fopen($url, 'rb', false, $ctx);
        if ($h === false) {
            throw new NetworkException('Could not reach the license server');
        }
        // 'timeout' above is for one read: an answer sent a byte at a time would hold the
        // app far longer, so the whole answer has to be here by the end of it.
        $text = '';
        while (!feof($h)) {
            $left = $end - microtime(true);
            if ($left <= 0) {
                fclose($h);
                throw new NetworkException('The license server did not finish its answer in time');
            }
            stream_set_timeout($h, (int) $left, (int) (($left - (int) $left) * 1000000));
            // One byte, then what came with it: PHP waits for all it is asked for when the
            // answer is chunked, however long that takes.
            $chunk = fread($h, 1);
            $more = is_string($chunk) && $chunk !== '' ? (int) (stream_get_meta_data($h)['unread_bytes'] ?? 0) : 0;
            if ($more > 0) {
                $chunk .= (string) fread($h, $more);
            }
            if ($chunk === false || ($chunk === '' && !empty(stream_get_meta_data($h)['timed_out']))) {
                break;
            }
            $text .= $chunk;
            if (strlen($text) > self::MAX_ANSWER) {
                fclose($h);
                throw new ProtocolException("The license server's answer is too large");
            }
        }
        $meta = stream_get_meta_data($h);
        fclose($h);
        $first = isset($meta['wrapper_data'][0]) ? (string) $meta['wrapper_data'][0] : '';
        if (!empty($meta['timed_out']) || !preg_match('#^HTTP/\S+ (\d{3})#', $first, $m)) {
            throw new NetworkException('Could not reach the license server: no answer');
        }
        $after = null;
        foreach ((array) $meta['wrapper_data'] as $line) {
            if (is_string($line) && stripos($line, 'Retry-After:') === 0) {
                $after = trim(substr($line, 12));
            }
        }
        return [(int) $m[1], $text, $after];
    }

    private static function publicKey(string $b64): string
    {
        if (!function_exists('sodium_crypto_sign_verify_detached')) {
            throw new ConfigException('The PHP extension "sodium" is needed. It is part of PHP: enable extension=sodium in php.ini.');
        }
        $raw = base64_decode(trim($b64), true);
        if ($raw === false || strlen($raw) !== 32) {
            throw new ConfigException('The public key must be the 32-byte Ed25519 key from the dashboard, base64');
        }
        return $raw;
    }

    /** @param mixed $sig */
    private static function verify(string $pk, string $message, $sig): bool
    {
        $raw = is_string($sig) ? base64_decode($sig, true) : false;
        if ($raw === false || strlen($raw) !== 64) {
            return false;
        }
        try {
            return sodium_crypto_sign_verify_detached($raw, $message, $pk);
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * Mirror of the server: null is "", booleans are "1" and "0".
     * @param mixed $v
     */
    private static function part($v): string
    {
        if (is_bool($v)) {
            return $v ? '1' : '0';
        }
        return is_scalar($v) ? (string) $v : '';
    }

    /** @return array<string,mixed> */
    private static function decodeObject(string $b64, string $what, ?string $message = null): array
    {
        if ($b64 === '') {
            return [];
        }
        $raw = base64_decode($b64, true);
        $d = is_string($raw) ? json_decode($raw, true, 64) : null;
        if (!is_array($d) || ltrim((string) $raw)[0] !== '{') {
            throw new SignatureException($message ?? 'Signed ' . $what . ' could not be decoded');
        }
        return $d;
    }

    /** @param array<string,mixed> $d */
    private static function usage(int $used, ?int $limit, array $d, int $spent): Usage
    {
        return new Usage($used, $limit, isset($d['reset']) && is_string($d['reset']) ? $d['reset'] : null, isset($d['resets_at']) && is_string($d['resets_at']) ? $d['resets_at'] : null, $spent);
    }

    private static function nonce(): string
    {
        return bin2hex(random_bytes(8));
    }

    /** @return array<string,mixed> */
    private static function readCache(string $file, string $id): array
    {
        $t = @file_get_contents($file, false, null, 0, 65536);
        $c = is_string($t) ? json_decode($t, true) : null;
        return is_array($c) && ($c['id'] ?? null) === $id ? $c : [];
    }

    /** @param array<string,mixed> $c */
    private static function writeCache(string $file, array $c): void
    {
        $tmp = $file . '.' . bin2hex(random_bytes(4)) . '.tmp';
        $text = (string) json_encode($c, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        // Not being able to store is no reason to stop the app.
        if (@file_put_contents($tmp, $text) !== strlen($text)) {
            @unlink($tmp);
            return;
        }
        @chmod($tmp, 0600);
        if (!@rename($tmp, $file)) {
            @unlink($tmp);
        }
    }
}
