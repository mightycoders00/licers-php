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
    public const VERSION = '1.3.0';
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
        $this->apiUrl = rtrim((string) ($options['api_url'] ?? self::DEFAULT_API), '/');
        $this->timeout = (float) ($options['timeout'] ?? 5);
        $this->productId = isset($options['product_id']) ? (string) $options['product_id'] : null;
        $this->appVersion = isset($options['app_version']) ? substr((string) $options['app_version'], 0, 40) : null;
        $this->hwid = isset($options['hwid']) ? substr((string) $options['hwid'], 0, 200) : null;
        $this->transport = $options['transport'] ?? null;
        $this->onNotice = $options['on_notice'] ?? null;
        $this->localServer = ($options['local_server'] ?? false) === true;
        if ($this->timeout <= 0) {
            throw new ConfigException('timeout must be more than 0');
        }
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
        [$status, $d] = $this->post('/api/v1/usage', self::keyBody($key) + ['hwid' => $hwid, 'amount' => $amount, 'nonce' => $n] + ($opId !== null ? ['op_id' => $opId] : []));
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
        return self::usage($d['used'], $limit, $d, $amount);
    }

    /** Read the balance without spending. */
    public function getUsage(string $key): Usage
    {
        return $this->recordUsage($key, 0);
    }

    // ---- remote variables ----------------------------------------------------------

    /**
     * Every remote variable this key may see (signature-checked).
     * @param string[]|null $names
     * @return array<string,string>
     */
    public function getVariables(string $key, ?array $names = null): array
    {
        $hwid = $this->device();
        $n = self::nonce();
        $body = self::keyBody($key) + ['hwid' => $hwid, 'nonce' => $n];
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
        return array_map(static function ($v) { return is_string($v) ? $v : (is_scalar($v) ? self::part($v) : (string) json_encode($v)); }, self::decodeObject($b64, 'variables'));
    }

    /** One remote variable, or the default when it isn't set for this key. */
    public function getVariable(string $key, string $name, ?string $default = null): ?string
    {
        $all = $this->getVariables($key, [$name]);
        return array_key_exists($name, $all) ? $all[$name] : $default;
    }

    // ---- floating seats -------------------------------------------------------------

    /** Take a seat. Signed and verified; throws SeatUnavailableException when all are taken. */
    public function lease(string $key): Lease
    {
        $hwid = $this->device();
        $n = self::nonce();
        [$status, $d] = $this->post('/api/v1/lease', $this->pinned(self::keyBody($key) + ['hwid' => $hwid, 'nonce' => $n, 'platform' => substr(PHP_OS_FAMILY . ' ' . php_uname('r'), 0, 60)]));
        $error = isset($d['error']) && is_string($d['error']) ? $d['error'] : null;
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
        $l->notAfter = $file !== null ? gmdate('Y-m-d\TH:i:s.000\Z', $file['expires_at']) : null;
        return $l;
    }

    /**
     * One heartbeat. "held" is a signed renewal, "lost" a refusal or a forged answer,
     * "unconfirmed" no answer (which never extends a seat by itself).
     * @return array{0:string,1:string|null} state and the new end
     */
    public function heartbeat(string $leaseId): array
    {
        $n = self::nonce();
        try {
            [$status, $d] = $this->post('/api/v1/heartbeat', ['lease_id' => $leaseId, 'nonce' => $n]);
        } catch (LicenseException $e) {
            return ['unconfirmed', null];
        }
        if ($status === 429) {
            return ['unconfirmed', null];
        }
        if ($status !== 200) {
            return ['lost', null];
        }
        try {
            $this->signed($d, ['pylicense.heartbeat.v1', $leaseId, $d['expires_at'] ?? null, $n], $n, 'Heartbeat', true);
            $file = $this->answerKey($d)[1];
        } catch (LicenseException $e) {
            return ['lost', null];
        }
        $end = self::part($d['expires_at']);
        // From a license server: never past the end of its signed file.
        if ($file !== null) {
            $fileEnd = gmdate('Y-m-d\TH:i:s.000\Z', $file['expires_at']);
            if ($end === '' || strcmp($end, $fileEnd) > 0) {
                $end = $fileEnd;
            }
        }
        return ['held', $end];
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
        [$status, $d] = $this->post('/api/v1/update', self::keyBody($key) + ['current_version' => $currentVersion, 'channel' => $channel, 'nonce' => $n, 'hwid' => $this->device()]);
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

    /**
     * Verify a signed .lic file (a path, or its text) with no network: signature, product,
     * expiry, device and operating system. The expiry uses the local clock, which the
     * customer controls, so keep offline files short-lived.
     * @param array{product_id?:string,hwid?:string} $options
     */
    public static function verifyOffline(string $publicKey, string $tokenOrPath, array $options = []): OfflineLicense
    {
        $pk = self::publicKey($publicKey);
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
        $parts = explode('.', trim($token));
        if (count($parts) !== 2 || $parts[0] === '' || !self::verify($pk, $parts[0], $parts[1])) {
            throw new SignatureException('Invalid or tampered license file');
        }
        $d = self::decodeObject($parts[0], 'license file', 'Invalid or tampered license file');
        if (isset($options['product_id']) && self::part($d['product_id'] ?? null) !== (string) $options['product_id']) {
            throw new ProductMismatchException('This license file is for a different product.');
        }
        $exp = $d['expires_at'] ?? null;
        if ($exp !== null && $exp !== 0) {
            if (!is_int($exp) && !is_float($exp)) {
                throw new InvalidLicenseException('License file has an unreadable expiry');
            }
            if (time() > $exp) {
                throw new InvalidLicenseException('License file has expired');
            }
        }
        if (!empty($d['hwid']) && $d['hwid'] !== ($options['hwid'] ?? Device::id())) {
            throw new InvalidLicenseException('License file is not valid for this machine');
        }
        if (!empty($d['os_lock']) && $d['os_lock'] !== Device::os()) {
            throw new InvalidLicenseException('License file is not valid on this operating system');
        }
        $l = new OfflineLicense();
        $l->key = self::part($d['key'] ?? null);
        $l->productId = self::part($d['product_id'] ?? null);
        $l->customer = isset($d['customer']) ? self::part($d['customer']) : null;
        $l->expiresAt = $exp === null || $exp === 0 ? null : (int) $exp;
        $l->hwid = !empty($d['hwid']) ? (string) $d['hwid'] : null;
        $l->osLock = !empty($d['os_lock']) ? (string) $d['os_lock'] : null;
        $l->features = is_array($d['features'] ?? null) ? $d['features'] : [];
        $l->raw = $d;
        return $l;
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
        $this->post('/api/v1/signout', ['token' => $token]);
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
        return ($d['signed_out'] ?? null) === true ? new SignedOutException($msg) : new InvalidLicenseException($msg);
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
            if (!is_array($j) || ($j['v'] ?? null) !== 1 || !is_int($j['seats'] ?? null) || !is_int($j['expires_at'] ?? null) || !is_string($j['server_pub'] ?? null)) {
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
        [$status, $text] = ($this->transport ?? [self::class, 'send'])($this->apiUrl . $path, (string) $json, $headers, $this->timeout);
        // Throttled is not refused, on every call (usage, variables, updates too):
        // a busy server must not tell a paying customer the key is invalid.
        if ($status === 429) {
            throw new RateLimitedException('The license server asked to slow down (HTTP 429). Try again in a minute.');
        }
        if ($status >= 500) {
            throw new ServerException('The license server had an error (HTTP ' . $status . ')');
        }
        if ($status >= 300 && $status < 400) {
            throw new ProtocolException('The license server answered with a redirect (HTTP ' . $status . '), which is never followed. Check api_url.');
        }
        if ($text === '') {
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
            curl_setopt_array($c, [
                CURLOPT_POST => true, CURLOPT_POSTFIELDS => $json, CURLOPT_HTTPHEADER => array_merge($headers, ['Expect:']), CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_CONNECTTIMEOUT_MS => (int) ($timeout * 1000), CURLOPT_TIMEOUT_MS => (int) ($timeout * 1000), CURLOPT_NOSIGNAL => true, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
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
            return [$status, $text];
        }
        $ctx = stream_context_create(['http' => ['method' => 'POST', 'header' => implode("\r\n", $headers), 'content' => $json, 'timeout' => $timeout, 'follow_location' => 0, 'ignore_errors' => true, 'protocol_version' => 1.1], 'ssl' => ['verify_peer' => true, 'verify_peer_name' => true]]);
        $h = @fopen($url, 'rb', false, $ctx);
        if ($h === false) {
            throw new NetworkException('Could not reach the license server');
        }
        $text = stream_get_contents($h, self::MAX_ANSWER + 1);
        if (is_string($text) && strlen($text) > self::MAX_ANSWER) {
            fclose($h);
            throw new ProtocolException("The license server's answer is too large");
        }
        $meta = stream_get_meta_data($h);
        fclose($h);
        $first = isset($meta['wrapper_data'][0]) ? (string) $meta['wrapper_data'][0] : '';
        if ($text === false || !empty($meta['timed_out']) || !preg_match('#^HTTP/\S+ (\d{3})#', $first, $m)) {
            throw new NetworkException('Could not reach the license server: no answer');
        }
        return [(int) $m[1], $text];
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
