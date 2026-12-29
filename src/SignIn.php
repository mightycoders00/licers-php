<?php
declare(strict_types=1);

namespace Licers;

/**
 * A sign-in waiting for the customer, from LicenseClient::startSignIn(): show $code,
 * send the customer to $url, then check() (a web page, on each visit) or wait() (a
 * script) for the token. The customer signs in to the customer portal with the email
 * on their license and approves this device.
 *
 * On a website, every request is a new process: keep $poll in the session (never show
 * it) and pick the sign-in up again with LicenseClient::resumeSignIn($poll).
 */
final class SignIn
{
    /** @var string Show this, like "BCDF-GHJK". */
    public $code = '';
    /** @var string Send the customer here. */
    public $url = '';
    /** @var int Seconds until the code runs out. */
    public $expiresIn = 600;
    /** @var string The secret that picks this sign-in up again. Keep it server-side. */
    public $poll = '';
    /** @var string|null Who approved, once approved. */
    public $email;
    /** @var int Seconds between checks the server asks for. */
    public $interval = 5;

    /** @var callable */
    private $send;

    /** @param callable $send function (string $path, array $body): array{0:int,1:array} */
    public function __construct(callable $send, string $poll)
    {
        $this->send = $send;
        $this->poll = $poll;
    }

    /**
     * Ask once: the token when approved, else null. Throws SignInDeniedException or
     * SignInExpiredException when the sign-in is over.
     */
    public function check(): ?string
    {
        [$status, $d] = ($this->send)('/api/v1/signin/poll', ['poll' => $this->poll]);
        $error = isset($d['error']) && is_string($d['error']) ? $d['error'] : null;
        if ($status !== 200) {
            throw new SignInException($error ?: 'Signing in failed', $status);
        }
        switch ($d['status'] ?? null) {
            case 'approved':
                $t = $d['token'] ?? null;
                if (!is_string($t) || strncmp($t, 'lst_', 4) !== 0) {
                    throw new ProtocolException('The sign-in answer has no token');
                }
                $this->email = isset($d['email']) && is_string($d['email']) ? $d['email'] : null;
                return $t;
            case 'denied':
                throw new SignInDeniedException($error ?: 'Signing in was declined');
            case 'expired':
                throw new SignInExpiredException($error ?: 'The sign-in code ran out');
            case 'slow_down':
                // At most a minute between asks, whatever the answer says.
                $this->interval = min(60, max($this->interval, is_int($d['interval'] ?? null) ? max(1, min(60, $d['interval'])) : $this->interval + 2));
                return null;
        }
        return null;
    }

    /**
     * Check until approved and return the token (blocking: for scripts, not web pages).
     * Network trouble is retried until the code runs out, or $timeout seconds.
     */
    public function wait(int $timeout = 0): string
    {
        $end = time() + ($timeout > 0 ? min($timeout, $this->expiresIn + 60) : $this->expiresIn + 60);
        $hold = 0;   // a busy server (429) said how long to leave it alone: for the next wait only
        while (true) {
            // Never sleeps past the time the sign-in (or the caller) has left.
            sleep(max(0, min(max(min($this->interval, 60), $hold), $end - time())));
            $hold = 0;
            try {
                $t = $this->check();
                if ($t !== null) {
                    return $t;
                }
            } catch (NetworkException $e) {
                $hold = $e instanceof RateLimitedException ? (int) $e->retryAfter : 0;
                // retried until the code runs out
            }
            if (time() >= $end) {
                throw new SignInExpiredException('Gave up waiting for the sign-in to be approved');
            }
        }
    }
}
