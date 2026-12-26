# Licers for PHP

License keys for PHP apps and WordPress plugins. Every answer is Ed25519-signed with your account key and
checked in your app, so a fake or replayed license server is refused. No dependencies. Free, with
[Licers](https://licers.com).

[Guide](https://licers.com/sdk/php) · [WordPress](https://licers.com/sdk/wordpress) · [Create an account](https://app.licers.com/register)

```sh
composer require licers/licers
```

PHP 7.4+ with sodium (part of PHP). Without Composer, `require 'autoload.php';`.

## Websites

In PHP every request starts from nothing. `validateCached()` asks the server at most once an hour, checks the
signature of the stored answer on every request, and keeps going through an outage:

```php
$client = new Licers\LicenseClient('YOUR_PUBLIC_KEY', [
    'product_id' => 'YOUR_PRODUCT_ID',
    'hwid' => Licers\Device::site('https://customer-site.example'),   // one website is one device
]);
$result = $client->validateCached($key, '/path/outside/web/root/license.json');
```

## WordPress plugins

[`wordpress/licers-wordpress.php`](wordpress/licers-wordpress.php) is one file without dependencies: license page,
checks twice a day, entitlements and automatic updates. Its header shows how to use it.

Your public key and product id are on the dashboard’s [Integration](https://app.licers.com/developers/integration) page. The public key is safe to ship inside your app. The longer examples below are complete files; the short ones show only the calls to add.

## Check a key

Run this when your app starts. The first check binds the device to the key; past the key’s device limit a new device is refused.

In the dashboard: create a product, then a license key for it.

```php
<?php
require __DIR__ . '/vendor/autoload.php';

use Licers\LicenseClient;
use Licers\LicenseException;
use Licers\NetworkException;
use Licers\ProtocolException;

$client = new LicenseClient('YOUR_PUBLIC_KEY', [   // safe to ship inside your app
    'product_id' => 'YOUR_PRODUCT_ID',   // your product: refuses keys for your other products
    'app_version' => '2.4.1',   // shows in Analytics -> App versions
]);
$key = 'XXXX-XXXX-XXXX-XXXX';   // the customer's license key

try {
    $result = $client->validate($key);
} catch (NetworkException | ProtocolException $e) {
    // Offline, the server is down, or a proxy or Wi-Fi login page answered instead.
    // That is not "unlicensed": try again, or allow a few days since the last good
    // check (validateCached does that).
    echo 'Could not reach the license server. Please try again.', PHP_EOL;
    exit(1);
} catch (LicenseException $e) {
    // A forged or replayed answer, or a key for another of your products.
    echo 'License check failed: ', $e->getMessage(), PHP_EOL;
    exit(1);
}

if (!$result->valid) {
    // Expired, revoked, device limit reached... the server says which.
    echo 'Not licensed: ', $result->error, PHP_EOL;
    exit(1);
}

echo 'Licensed. Expires: ', $result->expiresAt ?? 'never', PHP_EOL;
```

- A refused key is a normal answer with a message. An unreachable server is an error: never treat it as “unlicensed”.

`validate` returns a result with `valid === false` when the server refuses the key. Everything else is an exception.

## Entitlements

Switch features on per key: true/false, numbers or text. They come from the signed answer.

In the dashboard: set Entitlements (JSON) on the key or on its plan, for example {"pro": true, "seats": 5}.

```php
<?php
require __DIR__ . '/vendor/autoload.php';

use Licers\LicenseClient;

$client = new LicenseClient('YOUR_PUBLIC_KEY', [   // safe to ship inside your app
    'product_id' => 'YOUR_PRODUCT_ID',   // your product: refuses keys for your other products
    'app_version' => '2.4.1',   // shows in Analytics -> App versions
]);
$key = 'XXXX-XXXX-XXXX-XXXX';   // the customer's license key

$result = $client->validate($key);   // first: this activates the device on the key
if (!$result->valid) {
    echo 'Not licensed: ', $result->error, PHP_EOL;
    exit(1);
}

// Entitlements of this key, for example ['pro' => true, 'seats' => 5, 'tier' => 'gold'].
// They are read from the signed copy, so nobody can edit them on the way.
if ($result->feature('pro') === true) {
    echo 'Pro features unlocked', PHP_EOL;
}

$seats = $result->feature('seats', 1);        // 1 when the key has no "seats"
$tier = $result->feature('tier', 'basic');
echo 'Seats: ', $seats, ' Tier: ', $tier, ' All: ', json_encode($result->features), PHP_EOL;
```

- Compare with true exactly. The text "false" is not the same as false.

## Offline file

Check a signed .lic file with no internet at all, for air-gapped machines. Signature, product, expiry, device and operating system are all checked on the computer.

1. Your app shows its device id, and the customer sends it to you.
2. License keys → ⋯ → Offline license file: paste the device id, set how many days it lasts, download the .lic file.
3. Send it to the customer. Your app reads it from disk.

```php
<?php
require __DIR__ . '/vendor/autoload.php';

use Licers\Device;
use Licers\LicenseClient;
use Licers\LicenseException;
use Licers\SignatureException;

// 1. Show this to the customer. They send it to you, and you create the file
//    for that device: License keys -> ... -> Offline license file.
echo 'Device id: ', Device::id(), PHP_EOL;

// 2. The customer saves the file next to your app. No network is used here.
try {
    $license = LicenseClient::verifyOffline('YOUR_PUBLIC_KEY', 'license.lic', [
        'product_id' => 'YOUR_PRODUCT_ID',   // required: files for your other products are refused
    ]);
} catch (SignatureException $e) {
    echo 'The license file is missing, damaged or was edited.', PHP_EOL;
    exit(1);
} catch (LicenseException $e) {
    echo 'License file refused: ', $e->getMessage(), PHP_EOL;   // expired, other device, OS or product
    exit(1);
}

// 3. Use it. It never returns an invalid license: it throws instead.
echo 'Licensed to: ', $license->customer, ' Expires (unix time): ', $license->expiresAt ?? 'never', PHP_EOL;
if ($license->feature('pro') === true) {
    echo 'Pro features unlocked', PHP_EOL;
}
```

- Revoking a key can’t reach a file you already sent, so give files a short life.
- The expiry uses the computer’s own clock.
- A file for every computer must be chosen on purpose: tick Any device (the API: any_device: true). A blank device id is refused.
- Air-gapped machines can also use a request code instead of the device id: see Air-gapped activation in the docs.

## With a request code (no device id to type)

The offline app shows a request code. The customer opens
https://licers.com/activate on any phone or computer that is online, pastes the
code, and brings the signed file back. Turn on "Customers activate offline" for
the product on the Products page (or paste the code in the dashboard where the
device id goes). The answer must come from a request this computer made, within
7 days, and is taken once. The SDK also refuses a file when the computer's clock
was set back.

```php
$req = $client->offlineRequest($key);   // show $req->code, or $req->url as a QR code
$lic = LicenseClient::activateOffline($publicKey, $answer, 'license.lic', ['product_id' => $productId]);
LicenseClient::verifyOffline($publicKey, 'license.lic', ['product_id' => $productId]);   // every start
echo LicenseClient::returnOffline($publicKey, 'license.lic')->code;   // moving computers
```

A return code entered at /activate frees the device place (it counts against the
product's device removals per 30 days). Refusals throw `InvalidLicenseException`; `$e->reason` says why: `not_requested`, `activation_window`,
`returned`, `clock_set_back`, `clock_behind`.

## Check-in (files that must be renewed)

With "Files must be renewed" on for the product, every offline file ends within
that many days. Before then the app makes a renewal code from its file (no key
needed); the customer enters it at /activate and brings the new file back. It
works only while the key is still good, so a revoked or ended key reaches the
computer in time. When a file ends and the key goes on, the check refuses it
with the code `renewal_due`.

```php
$ren = $client->offlineRenewal('license.lic');   // show $ren->code, or $ren->url as a QR code
LicenseClient::activateOffline($publicKey, $answer, 'license.lic', ['product_id' => $productId]);   // replaces the old file
```

## Usage credits offline

With "Offline usage credits" on for the product, every offline file carries up to
that many of the key's usage credits (taken from its balance when the file is made
or renewed). The app spends them with no network, never past what the file
carries. Credits a file doesn't use stay spent; a renewed file carries a fresh
allowance. The count is kept on the computer: someone who deletes it can spend the
file's credits again until the file ends, so keep files short with "Files must be
renewed".

```php
$c = $client->offlineCredits('license.lic', 1);   // 0 only reads: $c->used, $c->remaining, $c->credits
// UsageExceededException when used up; InvalidLicenseException reason "no_offline_credits" without credits
```

## Sign in with email

Instead of a key: the customer signs in to the customer portal with the email on
their license and approves this site or computer. The token works wherever a key
does. Turn on "Sign in with email" for the product on the Products page first;
set the `product_id` option.

```php
$s = $client->startSignIn();             // show $s->code, link to $s->url
$_SESSION['licers_poll'] = $s->poll;      // a web page: keep it on the server, never show it
// ... on each later page view:
$token = $client->resumeSignIn($_SESSION['licers_poll'])->check();   // null until approved
// in a script, instead: $token = $s->wait();
$result = $client->validate($token);     // keep the token, use it instead of the key
if ($result->signedOut) { /* signed out in the portal or dashboard: forget it, sign in again */ }
$client->signOut($token);                // your site's "Sign out"
```

Calls throw `SignedOutException` (an `InvalidLicenseException`) when the
sign-in has ended. Checking can end with `SignInDeniedException` or
`SignInExpiredException`.

## License server (no internet)

For networks without internet, the customer runs the free Licers License Server
(https://licers.com/docs#license-server). Point the client at it with `'api_url' => 'http://licensing-pc:8090'`,
`'product_id'` and `'local_server' => true`, then `validate('')` (the key can be empty). The
SDK checks the server's file with your public key; entitlements, end date and
seat limit come from that file, and no seat lasts beyond the file. License-server
mode must be on: only then are the server's answers trusted, and only for
validating and seats. Usage credits, remote variables and update checks always
come from Licers itself.

## Deactivate this computer

Your app's "Deactivate" button: frees this computer's place on the key, so the
customer can use it on another computer without asking you. It counts against
the same 30-day allowance as removals in the customer portal (Portal settings).

```php
$left = $client->deactivate($key);   // InvalidLicenseException: $e->reason says why
```

A refusal says why: not activated on this computer, or the seller's rules (turned
off, or the allowance used up; the message says whom to contact). A network
error means it may still be activated. Forget the key on this device after a
success.

## Usage credits

Meter what the customer does: “100 exports”, “5,000 AI calls a month”. Spending is all or nothing.

In the dashboard: give the key a credit limit, and a daily or monthly refill if you want one.

```php
<?php
require __DIR__ . '/vendor/autoload.php';

use Licers\LicenseClient;
use Licers\UsageExceededException;

$client = new LicenseClient('YOUR_PUBLIC_KEY', [   // safe to ship inside your app
    'product_id' => 'YOUR_PRODUCT_ID',   // your product: refuses keys for your other products
    'app_version' => '2.4.1',   // shows in Analytics -> App versions
]);
$key = 'XXXX-XXXX-XXXX-XXXX';   // the customer's license key

$result = $client->validate($key);   // first: this activates the device on the key
if (!$result->valid) {
    echo 'Not licensed: ', $result->error, PHP_EOL;
    exit(1);
}

echo 'Left: ', $client->getUsage($key)->remaining ?? 'no limit', PHP_EOL;   // reads only

// Save this id with the job BEFORE spending. After a lost answer, call again with the same id and amount: within 7 days it is charged only once.
$opId = 'export:job-1042';
try {
    $usage = $client->recordUsage($key, 1, $opId);   // spend 1 credit, all or nothing
    echo 'Done. ', $usage->remaining ?? 'Unlimited', ' credits left', PHP_EOL;
} catch (UsageExceededException $e) {
    echo 'Out of credits. Refill: ', $e->usage['resets_at'] ?? 'buy more', PHP_EOL;
}
```

- Check the key on this device first.
- Give each spend an operation id (op_id) and save it with the job first. After a network error, send the same op_id and amount again: within 7 days it is charged only once. A balance can’t tell you whether this job was charged.

## Remote variables

Values you change in the dashboard without shipping an update: a link, a message, a switch.

In the dashboard: add them on the Remote Variables page.

```php
<?php
require __DIR__ . '/vendor/autoload.php';

use Licers\LicenseClient;

$client = new LicenseClient('YOUR_PUBLIC_KEY', [   // safe to ship inside your app
    'product_id' => 'YOUR_PRODUCT_ID',   // your product: refuses keys for your other products
    'app_version' => '2.4.1',   // shows in Analytics -> App versions
]);
$key = 'XXXX-XXXX-XXXX-XXXX';   // the customer's license key

$result = $client->validate($key);   // first: this activates the device on the key
if (!$result->valid) {
    echo 'Not licensed: ', $result->error, PHP_EOL;
    exit(1);
}

// Values you set on the Remote Variables page. Signed, and only for valid keys.
$url = $client->getVariable($key, 'download_url');       // null when it isn't set
$theme = $client->getVariable($key, 'theme', 'dark');    // or your own default
$everything = $client->getVariables($key);               // all this key may see

echo $url, ' ', $theme, ' ', json_encode($everything, JSON_UNESCAPED_SLASHES), PHP_EOL;
```

- Check the key on this device first.
- Values are text. A product’s value wins over one for all products.

## Floating seats

Let only N people run the app at the same time, on any computers.

In the dashboard: set Max concurrent sessions on the key.

```php
<?php
require __DIR__ . '/vendor/autoload.php';

use Licers\LicenseClient;
use Licers\SeatUnavailableException;

$client = new LicenseClient('YOUR_PUBLIC_KEY', [   // safe to ship inside your app
    'product_id' => 'YOUR_PRODUCT_ID',   // your product: refuses keys for your other products
    'app_version' => '2.4.1',   // shows in Analytics -> App versions
]);
$key = 'XXXX-XXXX-XXXX-XXXX';   // the customer's license key

try {
    $seat = $client->session($key);
    echo 'Seat taken: ', $seat->seatsUsed, ' of ', $seat->seatsMax, PHP_EOL;

    foreach (['job 1', 'job 2'] as $job) {
        // ... your work runs here. Call this at least once a minute: it sends the
        // heartbeat when one is due, and throws once the seat is gone.
        $seat->keepAlive();
    }

    $seat->stop();   // frees the seat for someone else
} catch (SeatUnavailableException $e) {
    echo 'No seat: ', $e->getMessage(), PHP_EOL;
}
```

- If the server can’t be reached, the seat is kept until its last signed expiry and then given up.
- A crashed app frees its seat by itself after the session timeout.

## Updates

Tell the customer about a new version. Only a valid, active key is given the download link.

In the dashboard: on the Releases page, add the version and upload its file, or give an https download link with the file’s SHA-256 (required for a link: the SDK checks the download against it).

```php
<?php
require __DIR__ . '/vendor/autoload.php';

use Licers\LicenseClient;
use Licers\SignatureException;

$client = new LicenseClient('YOUR_PUBLIC_KEY', [   // safe to ship inside your app
    'product_id' => 'YOUR_PRODUCT_ID',   // your product: refuses keys for your other products
    'app_version' => '2.4.1',   // shows in Analytics -> App versions
]);
$key = 'XXXX-XXXX-XXXX-XXXX';   // the customer's license key

$update = $client->checkUpdate($key, '2.4.1', 'stable');   // or 'beta'

if ($update->updateAvailable) {
    echo 'New version: ', $update->version, PHP_EOL;
    echo "What's new: ", $update->notes, PHP_EOL;
    echo 'Download: ', $update->downloadUrl, PHP_EOL;
    // The answer and the file's SHA-256 are signed; downloadUrl and notes are not.
    // Save the download to a file, then check it before you run or install it:
    try {
        LicenseClient::verifyDownload($update, 'downloaded-setup.exe');
        echo 'The download is genuine: safe to install.', PHP_EOL;
    } catch (SignatureException $e) {
        echo 'Do not install it: ', $e->getMessage(), PHP_EOL;
    }
} else {
    echo 'No update available for this license and channel.', PHP_EOL;
}
```

- The answer is signed, including “no update”. The download link is not: check its host and the file’s hash.
- “No update” also means none this key may have: an empty channel, or a key whose updates ended (it keeps the versions released until then). For the second the answer carries updates_ended and updates_until (Node: updatesEnded, updatesUntil), not signed: offer a renewal.
- A refusal from the server says why in its code: revoked, expired, blocked, not_in_beta, os_locked, hwid_limit or not_activated.

## What's new in 2.1.1

- An empty 403, or a page from a proxy or firewall, no longer ends a floating seat: only Licers' own refusal does.
- **A plain `http://` address** in `api_url` works as before and is warned about once: anyone on the network can read the
  license key. A later version will refuse it. `http://licers.com` becomes `https://` by itself, and a local license
  server on your own network stays fine.
- **A slow server** can no longer hold a call past the timeout without the cURL extension too.
- **Returning an offline license** counts the credits other copies of the app spend at that moment.
- **Taking an offline answer:** two copies of the app with the same answer can't both take it, a file that can't be saved
  keeps the request open, and on Windows the save waits while another copy reads the file.
- **The device id** stays one when several copies of the app start together for the first time.

## What's new in 2.1

- **Floating seats:** the time left is counted by the server's clock, so a wrong computer clock can't end a seat.
- **Offline credits:** copies of the app running together no longer lose each other's spends.
- **Refused update checks and calls** carry the server's reason in the exception's `reason` (for example `not_in_beta`).
- **Update checks** send the operating system, so a key locked to one OS gets its updates after an offline activation too.
- **Returning an offline license** gives the code even when the file can't be deleted.

## Upgrading from 1.x

2.0.0 changes one thing: **offline checks need your product id.**
`verifyOffline`, `activateOffline` and `useOfflineCredits` throw
`ConfigException` when `'product_id'` is missing or empty, before the file is
read. A client's `offlineCredits()` fills it from the client's `product_id`. One
keypair signs every product of your account, so without it a file for a cheaper
product would pass. Everything else works as in 1.4.

## Errors

| Error | Meaning |
|---|---|
| `NetworkException` | Server unreachable: retry, or apply a grace period |
| `ServerException` | The server answered 5xx: an outage, not a verdict on the key |
| `SignatureException` | Signature or nonce check failed: forged, edited or replayed (or a damaged license file) |
| `ProductMismatchException` | Correctly signed, but for another of your products |
| `InvalidLicenseException` | The server (or an offline file) refused the key |
| `UsageExceededException` | Not enough credits; nothing was spent |
| `SeatUnavailableException` | No free floating seat, or a held seat was lost |
| `ProtocolException` | Not a usable reply (a proxy or captive portal; redirects are never followed) |

## Tests

`php tests/run.php` in the [Licers repository](https://licers.com) uses a fake server that signs with a real key and
misbehaves on purpose: forged, replayed and unsigned answers, the wrong product, outages, redirects and damaged files.
