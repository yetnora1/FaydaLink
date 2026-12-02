<?php
// End-to-end check of FaydaConnect.php against a running ReadyLink portal.
// Usage: php test.php [portal URL, default http://localhost:5080]
declare(strict_types=1);
require __DIR__ . '/FaydaConnect.php';

$BASE = rtrim($argv[1] ?? 'http://localhost:5080', '/');
const REDIRECT = 'http://localhost:3000/callback';
$failures = 0;

function http(string $method, string $url, array $headers = [], ?string $body = null, ?array &$cookies = null): array
{
    if ($cookies) {
        $headers[] = 'Cookie: ' . implode('; ', array_map(fn ($k, $v) => "$k=$v", array_keys($cookies), $cookies));
    }
    $ctx = stream_context_create(['http' => [
        'method' => $method, 'header' => implode("\r\n", $headers), 'content' => $body ?? '',
        'ignore_errors' => true, 'follow_location' => 0,
    ]]);
    $text = file_get_contents($url, false, $ctx);
    $status = 0;
    $location = null;
    foreach ($http_response_header as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) $status = (int)$m[1];
        if (stripos($line, 'Location:') === 0) $location = trim(substr($line, 9));
        if ($cookies !== null && preg_match('#^Set-Cookie:\s*([^=;\s]+)=([^;]*)#i', $line, $c)) {
            if ($c[2] === '') unset($cookies[$c[1]]); else $cookies[$c[1]] = $c[2];
        }
    }
    return [$status, $text, $location];
}

/** A signed-in portal session: keeps cookies and sends the anti-forgery token on every change. */
final class Session
{
    public array $cookies = [];
    private ?string $csrf = null;

    public function api(string $path, string $method = 'GET', ?array $body = null): ?array
    {
        global $BASE;
        $headers = ['Content-Type: application/json'];
        if ($method !== 'GET') {
            if ($this->csrf === null) {
                [, $t] = http('GET', "$BASE/api/auth/csrf", [], null, $this->cookies);
                $this->csrf = json_decode($t, true)['token'];
            }
            $headers[] = 'X-CSRF-Token: ' . $this->csrf;
        }
        [$status, $text] = http($method, $BASE . $path, $headers, $body === null ? null : json_encode($body), $this->cookies);
        if (str_starts_with($path, '/api/auth/') && $method !== 'GET') $this->csrf = null;
        if ($status >= 400) throw new RuntimeException("$method $path -> $status $text");
        return $text ? json_decode($text, true) : null;
    }
}

function b64u(string $b): string { return rtrim(strtr(base64_encode($b), '+/', '-_'), '='); }

function newKey(string $use): array
{
    // On Windows, PHP can only make keys if it knows where openssl.cnf is; the PHP zip ships one in extras/ssl.
    $options = ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048];
    $bundled = dirname(PHP_BINARY) . '/extras/ssl/openssl.cnf';
    if (!getenv('OPENSSL_CONF') && is_file($bundled)) $options['config'] = $bundled;
    $k = openssl_pkey_new($options);
    if ($k === false) throw new RuntimeException('PHP could not create a test key. Set OPENSSL_CONF to your openssl.cnf.');
    $r = openssl_pkey_get_details($k)['rsa'];
    $jwk = ['kty' => 'RSA', 'use' => $use, 'n' => b64u($r['n']), 'e' => b64u($r['e']), 'd' => b64u($r['d']), 'p' => b64u($r['p']),
        'q' => b64u($r['q']), 'dp' => b64u($r['dmp1']), 'dq' => b64u($r['dmq1']), 'qi' => b64u($r['iqmp'])];
    openssl_pkey_export($k, $pem, null, isset($options['config']) ? ['config' => $options['config']] : null);
    return ['jwk' => $jwk, 'pem' => $pem, 'public' => json_encode(['kty' => 'RSA', 'n' => $jwk['n'], 'e' => $jwk['e'], 'use' => $use])];
}

function register(bool $encrypt = false): array
{
    $s = new Session();
    $tag = bin2hex(random_bytes(3));
    $id = $s->api('/api/auth/signup', 'POST', ['name' => 'PHP Tester', 'email' => "php.$tag@connector-test.example", 'password' => "php connector test $tag",
        'organisationType' => 'Other', 'organisationName' => "PHP connector test $tag", 'useCase' => 'Testing the PHP connector end to end.',
        'techContactName' => 'Dev', 'techContactEmail' => 'dev@php.example', 'stack' => 'php'])['requestId'];
    $s->api("/api/requests/$id/data-access", 'PUT', ['claims' => ['name', 'gender', 'phone_number'], 'authMethods' => ['otp'], 'purpose' => 'Verify members in our PHP portal.']);
    $signing = newKey('sig');
    $enc = $encrypt ? newKey('enc') : null;
    $s->api("/api/requests/$id/keys", 'PUT', ['publicKey' => $signing['public']]);
    $clientId = $s->api("/api/requests/$id/app", 'PUT', ['appName' => 'PHP test', 'redirectUris' => [REDIRECT], 'encryptionPublicKey' => $enc['public'] ?? null])['clientId'];
    return ['id' => $id, 'clientId' => $clientId, 'signing' => $signing, 'enc' => $enc, 'session' => $s];
}

function signIn(string $url, string $person = 't2'): array
{
    global $BASE;
    [, $page] = http('GET', $url);
    if (!preg_match('/name="txn" value="([^"]+)"/', $page, $m)) throw new RuntimeException('No sign-in form');
    $txn = $m[1];
    $form = ['Content-Type: application/x-www-form-urlencoded'];
    [, $consent] = http('POST', "$BASE/sim/authorize/signin", $form, http_build_query(['txn' => $txn, 'person' => $person, 'method' => 'otp', 'otp' => '111111']));
    if (!str_contains($consent, 'Share your details')) throw new RuntimeException('No consent page');
    [, , $location] = http('POST', "$BASE/sim/authorize/consent", $form, http_build_query(['txn' => $txn, 'action' => 'allow']));
    parse_str((string)parse_url((string)$location, PHP_URL_QUERY), $q);
    return $q;
}

function check(string $name, callable $fn): void
{
    global $failures;
    try { $fn(); echo "  ok   $name\n"; } catch (Throwable $e) { $failures++; echo "  FAIL $name\n       {$e->getMessage()}\n"; }
}

function expect(bool $cond, string $msg): void { if (!$cond) throw new RuntimeException($msg); }

echo "PHP connector against $BASE\n";

check('signs in with a JWK key and returns verified details', function () use ($BASE) {
    $r = register();
    $fayda = new FaydaConnect(['authority' => "$BASE/sim", 'clientId' => $r['clientId'], 'redirectUri' => REDIRECT,
        'signingKey' => json_encode($r['signing']['jwk']), 'claims' => ['name', 'gender', 'phone_number']]);
    $pending = $fayda->beginSignIn();
    $result = $fayda->completeSignIn(signIn($pending['url']), $pending);
    expect($result['claims']['name'] === 'Dawit Alemu', 'name was ' . ($result['claims']['name'] ?? 'missing'));
    expect($result['claims']['phone_number'] === '+251000000102', 'phone missing');
    $view = $r["session"]->api("/api/requests/{$r['id']}");
    $testing = array_values(array_filter($view['stages'], fn ($s) => $s['key'] === 'Testing'))[0];
    expect($testing['status'] === 'Done', 'connection test not marked passed');
});

check('signs in with a PEM key and decrypts encrypted details (OAEP-SHA256)', function () use ($BASE) {
    $r = register(true);
    $fayda = new FaydaConnect(['authority' => "$BASE/sim", 'clientId' => $r['clientId'], 'redirectUri' => REDIRECT,
        'signingKey' => $r['signing']['pem'], 'encryptionKey' => $r['enc']['jwk'], 'claims' => ['name']]);
    $pending = $fayda->beginSignIn();
    $result = $fayda->completeSignIn(signIn($pending['url'], 't1'), $pending);
    expect($result['claims']['name'] === 'Hana Tesfaye', 'name was ' . ($result['claims']['name'] ?? 'missing'));
});

check('the connection check passes', function () use ($BASE) {
    $r = register();
    $fayda = new FaydaConnect(['authority' => "$BASE/sim", 'clientId' => $r['clientId'], 'redirectUri' => REDIRECT,
        'signingKey' => $r['signing']['jwk'], 'claims' => ['name', 'gender']]);
    $failed = array_filter($fayda->check(), fn ($c) => !$c['ok']);
    expect(!$failed, 'failed: ' . implode('; ', array_map(fn ($c) => "{$c['name']}: {$c['detail']}", $failed)));
});

check('a wrong signing key fails with invalid_client and a hint', function () use ($BASE) {
    $r = register();
    $fayda = new FaydaConnect(['authority' => "$BASE/sim", 'clientId' => $r['clientId'], 'redirectUri' => REDIRECT, 'signingKey' => newKey('sig')['jwk']]);
    $pending = $fayda->beginSignIn();
    $q = signIn($pending['url']);
    try { $fayda->completeSignIn($q, $pending); throw new RuntimeException('expected a failure'); }
    catch (FaydaConnectException $e) { expect($e->error === 'invalid_client' && str_contains((string)$e->hint, 'private key'), $e->getMessage()); }
});

check('verifies RS256 and PS256 signatures and refuses tampering, other keys and other algorithms', function () {
    $key = newKey('sig');
    $other = newKey('sig');
    $priv = openssl_pkey_get_private($key['pem']);
    $pub = openssl_pkey_get_public(openssl_pkey_get_details($priv)['key']);
    $otherPub = openssl_pkey_get_public(openssl_pkey_get_details(openssl_pkey_get_private($other['pem']))['key']);
    $input = 'eyJhbGciOiJQUzI1NiJ9.eyJzdWIiOiJ4In0';
    $verify = new ReflectionMethod(FaydaConnect::class, 'verifySignature');
    $verify->setAccessible(true);

    openssl_sign($input, $rs, $priv, OPENSSL_ALGO_SHA256);
    // PS256 made by hand (EMSA-PSS-ENCODE, RFC 8017 9.1.1), because PHP's openssl can't sign with PSS.
    $emLen = 256;
    $salt = random_bytes(32);
    $h = hash('sha256', str_repeat("\x00", 8) . hash('sha256', $input, true) . $salt, true);
    $db = str_repeat("\x00", $emLen - 32 - 32 - 2) . "\x01" . $salt;
    $mask = '';
    for ($i = 0; strlen($mask) < strlen($db); $i++) $mask .= hash('sha256', $h . pack('N', $i), true);
    $masked = $db ^ substr($mask, 0, strlen($db));
    $masked[0] = chr(ord($masked[0]) & 0x7F);
    openssl_private_encrypt($masked . $h . "\xbc", $ps, $priv, OPENSSL_NO_PADDING);

    foreach (['RS256' => $rs, 'PS256' => $ps] as $alg => $sig) {
        expect($verify->invoke(null, $alg, $input, $sig, $pub), "$alg: a valid signature was refused");
        $bad = $sig;
        $bad[10] = chr(ord($bad[10]) ^ 1);
        expect(!$verify->invoke(null, $alg, $input, $bad, $pub), "$alg: a tampered signature was accepted");
        expect(!$verify->invoke(null, $alg, $input, $sig, $otherPub), "$alg: another key was accepted");
    }
    expect(!$verify->invoke(null, 'none', $input, '', $pub), 'alg none was accepted');
    expect(!$verify->invoke(null, 'HS256', $input, str_repeat('a', 32), $pub), 'HS256 was accepted');
});

echo $failures ? "\n$failures failed\n" : "\nAll passed\n";
exit($failures ? 1 : 0);
