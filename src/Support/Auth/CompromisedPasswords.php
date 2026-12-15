<?php

namespace Datalogix\GuardianPasswordPolicy\Support\Auth;

use Datalogix\Guardian\Support\Security\KeyedHash;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Client\Factory as HttpFactory;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;
use Illuminate\Validation\NotPwnedVerifier;
use Throwable;

/**
 * Whether a password appears in data breaches, by Have I Been Pwned: it only gets the first 5 characters
 * of its SHA-1 hash. Asked once per password and per period, and taken as safe when it doesn't answer.
 */
class CompromisedPasswords
{
    public const CACHE_SECONDS = 30 * 86400;

    public const TIMEOUT_SECONDS = 5;

    /**
     * @param  Model&Authenticatable  $user
     */
    public function isCompromised(Model $user, string $password): bool
    {
        $key = 'guardian:compromised:'.KeyedHash::make($user->getAuthIdentifier().'|'.$user->getAuthPassword());
        $cache = Cache::store(config('guardian.cache_store'));

        if ($cache->has($key)) {
            return false;
        }

        $found = $this->lookup($password);

        if ($found === true) {
            return true;
        }

        // Only an answer is kept: one that could not be asked is asked again on the next login.
        if ($found === false) {
            $cache->put($key, true, static::CACHE_SECONDS);
        }

        return false;
    }

    public function appearsInBreaches(string $password): bool
    {
        return $this->lookup($password) === true;
    }

    /**
     * Null when Have I Been Pwned could not be asked. Laravel's own verifier takes that as safe, and waits up
     * to 30 seconds for an answer: too long to log in. One bound by the application is asked instead.
     */
    protected function lookup(string $password): ?bool
    {
        $verifier = app(UncompromisedVerifier::class);

        if ($verifier::class !== NotPwnedVerifier::class) {
            try {
                return ! $verifier->verify(['value' => $password, 'threshold' => 0]);
            } catch (Throwable $exception) {
                report($exception);

                return null;
            }
        }

        $hash = strtoupper(sha1($password));
        $prefix = substr($hash, 0, 5);

        try {
            $response = app(HttpFactory::class)
                ->withHeaders(['Add-Padding' => 'true'])
                ->timeout(static::TIMEOUT_SECONDS)
                ->get('https://api.pwnedpasswords.com/range/'.$prefix);
        } catch (Throwable $exception) {
            report($exception);

            return null;
        }

        if (! $response->successful()) {
            return null;
        }

        // The padding adds suffixes counted 0.
        return Str::of($response->body())->trim()->explode("\n")->contains(function (string $line) use ($hash, $prefix): bool {
            [$suffix, $count] = array_pad(explode(':', trim($line)), 2, '0');

            return $prefix.$suffix === $hash && (int) $count > 0;
        });
    }
}
