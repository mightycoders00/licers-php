<?php
declare(strict_types=1);

namespace Licers;

/** What counts as one device. */
final class Device
{
    /** @var string|null */
    private static $cached;

    /**
     * This computer: the same id the Node, .NET, Java, Rust, Go and C SDKs compute.
     * For command-line tools and apps on the customer's own server. On shared hosting
     * every customer of the host has the same computer: use site() there.
     */
    public static function id(): string
    {
        if (self::$cached === null) {
            $machine = self::machineId();
            self::$cached = hash('sha256', 'licers:' . ($machine !== null ? $machine : self::storedId()));
        }
        return self::$cached;
    }

    /**
     * One website: "site:example.com/blog". For web apps and plugins. Upper case,
     * "www.", the port, a trailing slash and the query make no difference.
     */
    public static function site(string $url): string
    {
        $u = trim($url);
        if (!preg_match('#^[a-z][a-z0-9+.-]*://#i', $u)) {
            $u = 'https://' . $u;
        }
        $p = parse_url($u);
        $host = is_array($p) && isset($p['host']) ? strtolower(rtrim($p['host'], '.')) : '';
        if ($host === '') {
            throw new ConfigException('Not a web address: ' . substr($url, 0, 80));
        }
        if (strncmp($host, 'www.', 4) === 0 && substr_count($host, '.') > 1) {
            $host = substr($host, 4);
        }
        return substr('site:' . $host . rtrim(isset($p['path']) ? $p['path'] : '', '/'), 0, 200);
    }

    /** "windows", "macos", "linux" or "": the names the server uses. */
    public static function os(): string
    {
        switch (PHP_OS_FAMILY) {
            case 'Windows': return 'windows';
            case 'Darwin': return 'macos';
            case 'Linux': return 'linux';
            default: return '';
        }
    }

    private static function run(string $command): string
    {
        // Switched off on many shared hosts.
        $off = array_map('trim', explode(',', (string) ini_get('disable_functions')));
        if (!function_exists('shell_exec') || in_array('shell_exec', $off, true)) {
            return '';
        }
        $out = @shell_exec($command);
        return is_string($out) ? $out : '';
    }

    private static function machineId(): ?string
    {
        if (PHP_OS_FAMILY === 'Windows') {
            return preg_match('/MachineGuid\s+REG_SZ\s+([0-9a-fA-F-]{36})/', self::run('reg query HKLM\SOFTWARE\Microsoft\Cryptography /v MachineGuid /reg:64 2>NUL'), $m) ? $m[1] : null;
        }
        if (PHP_OS_FAMILY === 'Darwin') {
            return preg_match('/"IOPlatformUUID"\s*=\s*"([^"]+)"/', self::run('ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null'), $m) ? $m[1] : null;
        }
        foreach (['/etc/machine-id', '/var/lib/dbus/machine-id'] as $f) {
            $id = @file_get_contents($f);   // false under open_basedir
            if (is_string($id) && trim($id) !== '') {
                return trim($id);
            }
        }
        return null;
    }

    private static function dataDir(): string
    {
        $env = static function (string $n): ?string { $v = getenv($n); return is_string($v) && $v !== '' ? $v : null; };
        $home = $env('HOME') ?: ($env('USERPROFILE') ?: sys_get_temp_dir());
        if ($env('LICERS_HWID_DIR')) {
            return $env('LICERS_HWID_DIR');
        }
        if (PHP_OS_FAMILY === 'Windows') {
            return ($env('LOCALAPPDATA') ?: $home) . '/licers';
        }
        if (PHP_OS_FAMILY === 'Darwin') {
            return $home . '/Library/Application Support/licers';
        }
        return ($env('XDG_DATA_HOME') ?: $home . '/.local/share') . '/licers';
    }

    // Made exactly once, even when several processes start together.
    private static function storedId(): string
    {
        $file = self::dataDir() . '/device_id';
        $read = static function () use ($file): string { $v = @file_get_contents($file); return is_string($v) ? trim($v) : ''; };
        $have = $read();
        if ($have !== '') {
            return $have;
        }
        $fresh = bin2hex(random_bytes(16));
        if (!is_dir(dirname($file))) {
            @mkdir(dirname($file), 0700, true);
        }
        $h = @fopen($file, 'xb');   // fails when another process was first
        if ($h === false) {
            return $read() ?: $fresh;
        }
        fwrite($h, $fresh);
        fclose($h);
        @chmod($file, 0600);
        return $fresh;
    }
}
