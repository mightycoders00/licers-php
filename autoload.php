<?php
// For projects without Composer: require this file.
spl_autoload_register(static function ($class) {
    if (strncmp($class, 'Licers\\', 7) !== 0) {
        return;
    }
    static $all = null;
    if ($all === null) {
        $all = ['Exceptions' => ['LicenseException', 'NetworkException', 'RateLimitedException', 'ServerException', 'ProtocolException', 'SignatureException', 'InvalidLicenseException', 'ProductMismatchException', 'UsageExceededException', 'SeatUnavailableException', 'ConfigException', 'SignedOutException', 'SignInException', 'SignInDeniedException', 'SignInExpiredException'],
            'Results' => ['ValidationResult', 'Usage', 'Lease', 'UpdateInfo', 'RemoteVariables', 'OfflineLicense', 'OfflineCredits', 'OfflineCode']];
    }
    $name = substr($class, 7);
    foreach ($all as $file => $classes) {
        if (in_array($name, $classes, true)) {
            require_once __DIR__ . '/src/' . $file . '.php';
            return;
        }
    }
    if (preg_match('/^[A-Za-z]+$/', $name) && is_file(__DIR__ . '/src/' . $name . '.php')) {
        require_once __DIR__ . '/src/' . $name . '.php';
    }
});
