<?php
// FaydaConnect.php: sign people in with Fayda (eSignet) from PHP 8.1+. Needs only the openssl extension.
// Part of ReadyLink. Independent prototype for KAMA FaydaVerse 02. Not affiliated with Fayda or the National ID Program. Not an official Fayda SDK.
//
// Authorization code flow with PKCE (S256), private_key_jwt client authentication,
// RS256- or PS256-signed ID tokens and signed (optionally encrypted: RSA-OAEP(-256) with A128/192/256GCM) user info.
//
//   $fayda  = new FaydaConnect(['authority' => ..., 'clientId' => ..., 'redirectUri' => ..., 'signingKey' => ...]);
//   $signIn = $fayda->beginSignIn();                       // redirect to $signIn['url'], keep $signIn in the session
//   $result = $fayda->completeSignIn($_GET, $signIn);      // on your redirect URI
//   $checks = $fayda->check();                             // before going live: discovery, keys, clock

declare(strict_types=1);

final class FaydaConnectException extends RuntimeException
{
    public function __construct(public readonly string $error, public readonly string $description, public readonly ?string $hint = null)
    {
        parent::__construct($error . ': ' . $description . ($hint ? ' ' . $hint : ''));
    }
}

final class FaydaConnect
{
    public const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    private const HINTS = [
        'invalid_client' => 'Your signed client assertion was not accepted. Check clientId, and that signingKey is the private key matching the public key you registered.',
        'invalid_grant' => 'The code was already used, expired, or was issued for a different redirect address or code verifier. Start a fresh sign-in.',
        'invalid_request' => 'A required parameter is missing or malformed. Compare your request with the quickstart.',
    ];

    private array $o;
    private OpenSSLAsymmetricKey $signingKey;
    private string $kid;
    private ?OpenSSLAsymmetricKey $encryptionKey = null;
    private ?array $metadata = null;
    private ?array $jwks = null;
    /** @var callable(string, string, array, ?string): array{0:int,1:string} */
    private $http;

    public function __construct(array $options, ?callable $http = null)
    {
        $missing = array_values(array_filter(['authority', 'clientId', 'redirectUri', 'signingKey'], fn ($k) => empty($options[$k])));
        if ($missing) {
            throw new FaydaConnectException('missing_settings', 'Missing settings: ' . implode(', ', $missing) . '.',
                "Copy the values from the 'Test your connection' step of your onboarding page.");
        }
        $this->o = $options + [
            'scope' => 'openid profile',
            'acrValues' => 'mosip:idp:acr:generated-code',
            'claims' => ['name', 'birthdate', 'gender', 'phone_number'],
            'clockSkewSeconds' => 30,
            'assertionLifetimeSeconds' => 120,
        ];
        $this->o['authority'] = rtrim($this->o['authority'], '/');
        [$this->signingKey, $kid] = self::readPrivateKey($options['signingKey'], 'signing key');
        $this->kid = $kid ?? self::thumbprint($this->signingKey);
        if (!empty($options['encryptionKey'])) [$this->encryptionKey] = self::readPrivateKey($options['encryptionKey'], 'encryption key');
        $this->http = $http ?? [self::class, 'defaultHttp'];
    }

    /** Reads (and caches) the provider's discovery document. */
    public function metadata(): array
    {
        if ($this->metadata !== null) return $this->metadata;
        $url = $this->o['authority'] . '/.well-known/openid-configuration';
        [$status, $body] = ($this->http)('GET', $url, [], null);
        if ($status !== 200) {
            throw new FaydaConnectException('discovery_failed', "$url answered $status.", 'The authority should be the issuer URL, without /.well-known.');
        }
        $md = json_decode($body, true);
        if (!is_array($md) || rtrim((string)($md['issuer'] ?? ''), '/') !== $this->o['authority']) {
            throw new FaydaConnectException('issuer_mismatch', 'Discovery names a different issuer than ' . $this->o['authority'] . '.', 'Set authority to exactly the issuer value.');
        }
        return $this->metadata = $md;
    }

    /** Starts a sign-in. Redirect to $result['url'] and keep the whole array in the session. */
    public function beginSignIn(): array
    {
        $md = $this->metadata();
        $state = self::b64u(random_bytes(16));
        $nonce = self::b64u(random_bytes(16));
        $verifier = self::b64u(random_bytes(32));
        $userinfo = [];
        foreach (array_unique($this->o['claims']) as $c) $userinfo[$c] = ['essential' => true];
        $params = [
            'response_type' => 'code',
            'client_id' => $this->o['clientId'],
            'redirect_uri' => $this->o['redirectUri'],
            'scope' => $this->o['scope'],
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => self::b64u(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
            'acr_values' => $this->o['acrValues'],
            'claims' => json_encode(['userinfo' => (object)$userinfo, 'id_token' => new stdClass()], JSON_UNESCAPED_SLASHES),
            'display' => 'page',
            'prompt' => 'consent',
        ];
        if (!empty($this->o['uiLocales'])) $params['ui_locales'] = $this->o['uiLocales'];
        if (!empty($this->o['claimsLocales'])) $params['claims_locales'] = $this->o['claimsLocales'];
        $sep = str_contains($md['authorization_endpoint'], '?') ? '&' : '?';
        return [
            'url' => $md['authorization_endpoint'] . $sep . http_build_query($params, '', '&', PHP_QUERY_RFC3986),
            'state' => $state, 'nonce' => $nonce, 'codeVerifier' => $verifier, 'createdAt' => gmdate('c'),
        ];
    }

    /** Finishes a sign-in from the redirect's query ($_GET): checks state, exchanges the code, verifies tokens, fetches details. */
    public function completeSignIn(array $query, array $pending): array
    {
        if (!empty($query['error'])) {
            throw new FaydaConnectException((string)$query['error'], (string)($query['error_description'] ?? 'The sign-in did not complete.'),
                $query['error'] === 'access_denied' ? 'The person cancelled or declined consent. Offer them another try.' : null);
        }
        if (empty($query['state']) || !hash_equals((string)($pending['state'] ?? ''), (string)$query['state'])) {
            throw new FaydaConnectException('state_mismatch', 'The state returned does not match the one sent.', 'Look up the pending sign-in by the returned state.');
        }
        if (empty($query['code'])) throw new FaydaConnectException('missing_code', 'The redirect carried no authorization code.');

        $md = $this->metadata();
        $tokens = $this->exchange($md, (string)$query['code'], (string)$pending['codeVerifier']);
        if (empty($tokens['access_token']) || empty($tokens['id_token'])) {
            throw new FaydaConnectException('invalid_response', 'The token response is missing access_token or id_token.');
        }
        $id = $this->verifyJws($tokens['id_token'], $md);
        $this->checkIdToken($id, $md, (string)$pending['nonce']);
        $claims = $this->userinfo($md, $tokens['access_token']);
        if (isset($claims['sub']) && $claims['sub'] !== $id['sub']) {
            throw new FaydaConnectException('subject_mismatch', 'User info belongs to a different person than the ID token.');
        }
        return ['subject' => $id['sub'], 'claims' => $claims, 'idTokenClaims' => $id, 'accessToken' => $tokens['access_token'], 'acr' => $id['acr'] ?? null];
    }

    /**
     * Checks the connection before going live: the discovery document, the provider's keys, what it supports,
     * your signing key and your server's clock. Returns a list of ['name', 'ok', 'detail']. Nothing is sent on anyone's behalf.
     */
    public function check(): array
    {
        $checks = [];
        $add = function (string $name, bool $ok, string $detail) use (&$checks) { $checks[] = ['name' => $name, 'ok' => $ok, 'detail' => $detail]; };
        $bits = openssl_pkey_get_details($this->signingKey)['bits'] ?? 0;
        $add('Signing key', $bits >= 2048, "$bits-bit RSA private key, key ID {$this->kid}.");

        $url = $this->o['authority'] . '/.well-known/openid-configuration';
        try {
            [$status, $body] = ($this->http)('GET', $url, [], null);
            if ($status !== 200) throw new RuntimeException("$url answered $status.");
            $md = json_decode($body, true);
            if (!is_array($md) || rtrim((string)($md['issuer'] ?? ''), '/') !== $this->o['authority']) {
                throw new RuntimeException('The discovery document names a different issuer than ' . $this->o['authority'] . '.');
            }
            $this->metadata = $md;
            $add('Discovery document', true, "Read from $url; issuer {$md['issuer']}.");
        } catch (Throwable $e) {
            $add('Discovery document', false, $e->getMessage());
            return $checks;
        }

        $secure = static function ($e): bool {
            $p = parse_url((string)$e);
            return is_array($p) && (($p['scheme'] ?? '') === 'https' || in_array($p['host'] ?? '', ['localhost', '127.0.0.1', '::1'], true));
        };
        $add('Secure endpoints', $secure($md['authorization_endpoint'] ?? '') && $secure($md['token_endpoint'] ?? '') && $secure($md['userinfo_endpoint'] ?? '') && $secure($md['jwks_uri'] ?? ''),
            'Authorize, token, user-info and key addresses must use https.');
        $add('Client authentication', in_array('private_key_jwt', $md['token_endpoint_auth_methods_supported'] ?? [], true)
            && in_array('RS256', $md['token_endpoint_auth_signing_alg_values_supported'] ?? ['RS256'], true), 'The provider must accept private_key_jwt signed with RS256.');
        $add('PKCE', in_array('S256', $md['code_challenge_methods_supported'] ?? [], true), 'The provider must support code_challenge_method=S256.');
        $missing = isset($md['claims_supported']) ? array_values(array_diff($this->o['claims'], $md['claims_supported'])) : [];
        $add('Requested details', !$missing, $missing ? 'Not offered: ' . implode(', ', $missing) . '.' : 'All of ' . implode(', ', $this->o['claims']) . ' are offered.');
        $acrs = array_values(array_filter(explode(' ', $this->o['acrValues'])));
        $add('Sign-in methods', !isset($md['acr_values_supported']) || !array_diff($acrs, $md['acr_values_supported']), 'Asking for ' . implode(', ', $acrs) . '.');
        if ($this->encryptionKey !== null) {
            $encs = $md['userinfo_encryption_enc_values_supported'] ?? [];
            $add('Encrypted details', !$encs || (bool)array_intersect($encs, array_keys(self::CONTENT)),
                'Provider offers ' . (implode(', ', $encs) ?: 'nothing listed') . '; this connector reads ' . implode(', ', array_keys(self::CONTENT)) . '.');
        }
        try {
            [, $jwksBody] = ($this->http)('GET', $md['jwks_uri'], [], null);
            $n = count(array_filter(json_decode($jwksBody, true)['keys'] ?? [], fn ($k) => ($k['kty'] ?? '') === 'RSA'));
            $add('Provider keys', $n > 0, "$n RSA signing key(s) published at {$md['jwks_uri']}.");
        } catch (Throwable $e) {
            $add('Provider keys', false, $e->getMessage());
        }
        return $checks;
    }

    /** The signed JWT that proves your identity to the token endpoint (private_key_jwt). */
    public function clientAssertion(string $audience): string
    {
        $now = time();
        $input = self::b64u(json_encode(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $this->kid])) . '.' . self::b64u(json_encode([
            'iss' => $this->o['clientId'], 'sub' => $this->o['clientId'], 'aud' => $audience,
            'jti' => bin2hex(random_bytes(16)), 'iat' => $now, 'exp' => $now + $this->o['assertionLifetimeSeconds'],
        ], JSON_UNESCAPED_SLASHES));
        if (!openssl_sign($input, $signature, $this->signingKey, OPENSSL_ALGO_SHA256)) {
            throw new FaydaConnectException('signing_failed', 'Could not sign the client assertion.');
        }
        return $input . '.' . self::b64u($signature);
    }

    // ------------------------------------------------------------------ internals

    private function exchange(array $md, string $code, string $verifier): array
    {
        $body = http_build_query([
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->o['redirectUri'],
            'client_id' => $this->o['clientId'],
            'client_assertion_type' => self::ASSERTION_TYPE,
            'client_assertion' => $this->clientAssertion($md['token_endpoint']),
            'code_verifier' => $verifier,
        ], '', '&');
        [$status, $text] = ($this->http)('POST', $md['token_endpoint'], ['Content-Type: application/x-www-form-urlencoded', 'Accept: application/json'], $body);
        $json = json_decode($text, true);
        if ($status !== 200 || !is_array($json)) {
            $error = is_array($json) ? (string)($json['error'] ?? 'token_request_failed') : 'token_request_failed';
            throw new FaydaConnectException($error, is_array($json) ? (string)($json['error_description'] ?? "The token endpoint answered $status.") : "The token endpoint answered $status.", self::HINTS[$error] ?? null);
        }
        return $json;
    }

    private function userinfo(array $md, string $accessToken): array
    {
        [$status, $body] = ($this->http)('GET', $md['userinfo_endpoint'], ['Authorization: Bearer ' . $accessToken], null);
        if ($status !== 200) throw new FaydaConnectException('userinfo_failed', "The user-info endpoint answered $status.", 'Call it right after the token exchange.');
        $body = trim($body);
        if (substr_count($body, '.') === 4) {
            if ($this->encryptionKey === null) {
                throw new FaydaConnectException('encryption_key_missing', 'User info arrived encrypted.', 'Set encryptionKey to the private key whose public half you registered for encryption.');
            }
            $body = $this->decryptJwe($body);
        }
        return $this->verifyJws($body, $md);
    }

    private function verifyJws(string $compact, array $md): array
    {
        $parts = explode('.', trim($compact));
        if (count($parts) !== 3) throw new FaydaConnectException('invalid_token', 'A signed token has 3 parts; this one has ' . count($parts) . '.');
        $header = json_decode(self::b64uDecode($parts[0]), true);
        $payload = json_decode(self::b64uDecode($parts[1]), true);
        if (!is_array($header) || !is_array($payload)) throw new FaydaConnectException('invalid_token', 'The token is not valid base64url JSON.');
        if (!in_array($header['alg'] ?? null, ['RS256', 'PS256'], true)) throw new FaydaConnectException('invalid_signature', 'Tokens must be signed with RS256 or PS256.');
        for ($attempt = 0; $attempt < 2; $attempt++) {
            if ($this->jwks === null || $attempt === 1) {
                [, $text] = ($this->http)('GET', $md['jwks_uri'], [], null);
                $this->jwks = json_decode($text, true)['keys'] ?? [];
            }
            foreach ($this->jwks as $jwk) {
                if (isset($header['kid']) && ($jwk['kid'] ?? null) !== $header['kid']) continue;
                $ok = self::verifySignature($header['alg'], $parts[0] . '.' . $parts[1], self::b64uDecode($parts[2]), self::publicKeyFromJwk($jwk));
                if (!$ok) throw new FaydaConnectException('invalid_signature', 'A token from the provider failed its signature check.', 'Do not trust its contents.');
                return $payload;
            }
        }
        throw new FaydaConnectException('unknown_key', "The provider has no published key with id '" . ($header['kid'] ?? '') . "'.");
    }

    private function checkIdToken(array $p, array $md, string $nonce): void
    {
        $aud = is_array($p['aud'] ?? null) ? $p['aud'] : [$p['aud'] ?? null];
        if (($p['iss'] ?? null) !== $md['issuer']) throw new FaydaConnectException('invalid_id_token', "The ID token's issuer is not the expected provider.");
        if (!in_array($this->o['clientId'], $aud, true)) throw new FaydaConnectException('invalid_id_token', 'The ID token was issued for another app.');
        if (!is_int($p['exp'] ?? null) || $p['exp'] + $this->o['clockSkewSeconds'] < time()) {
            throw new FaydaConnectException('invalid_id_token', 'The ID token has expired.', 'Check that your server clock is correct.');
        }
        if (($p['nonce'] ?? null) !== $nonce) throw new FaydaConnectException('invalid_id_token', "The ID token's nonce does not match this sign-in.");
        if (empty($p['sub'])) throw new FaydaConnectException('invalid_id_token', 'The ID token has no subject.');
    }

    private const WRAP = ['RSA-OAEP-256' => 'sha256', 'RSA-OAEP' => 'sha1'];
    private const CONTENT = ['A128GCM' => ['aes-128-gcm', 16], 'A192GCM' => ['aes-192-gcm', 24], 'A256GCM' => ['aes-256-gcm', 32]];

    /** RSA-OAEP(-256) with AES-GCM. OAEP is decoded here because openssl_private_decrypt only offers OAEP with SHA-1. */
    private function decryptJwe(string $compact): string
    {
        [$h, $ek, $iv, $ct, $tag] = explode('.', $compact);
        $header = json_decode(self::b64uDecode($h), true);
        $hash = self::WRAP[$header['alg'] ?? ''] ?? null;
        $content = self::CONTENT[$header['enc'] ?? ''] ?? null;
        if ($hash === null || $content === null) {
            throw new FaydaConnectException('unsupported_encryption', 'Use RSA-OAEP or RSA-OAEP-256 with A128GCM, A192GCM or A256GCM.');
        }
        if (!openssl_private_decrypt(self::b64uDecode($ek), $em, $this->encryptionKey, OPENSSL_NO_PADDING)) {
            throw new FaydaConnectException('decryption_failed', 'Could not decrypt the content key.', 'Check encryptionKey is the key you registered.');
        }
        $cek = self::oaepDecode($em, $hash);
        if (strlen($cek) !== $content[1]) throw new FaydaConnectException('decryption_failed', 'The content key has the wrong length.');
        $plain = openssl_decrypt(self::b64uDecode($ct), $content[0], $cek, OPENSSL_RAW_DATA, self::b64uDecode($iv), self::b64uDecode($tag), $h);
        if ($plain === false) throw new FaydaConnectException('decryption_failed', 'The encrypted user info failed its integrity check.');
        return $plain;
    }

    /** RS256 through openssl; PS256 by hand (EMSA-PSS, RFC 8017 9.1.2, SHA-256, 32-byte salt), as openssl_verify has no PSS. */
    private static function verifySignature(string $alg, string $input, string $signature, $publicKey): bool
    {
        if ($alg === 'RS256') return openssl_verify($input, $signature, $publicKey, OPENSSL_ALGO_SHA256) === 1;
        if ($alg !== 'PS256') return false;
        $modBits = openssl_pkey_get_details($publicKey)['bits'];
        if (strlen($signature) !== intdiv($modBits + 7, 8) || !openssl_public_decrypt($signature, $em, $publicKey, OPENSSL_NO_PADDING)) return false;
        $emBits = $modBits - 1;
        $emLen = intdiv($emBits + 7, 8);
        if (strlen($em) > $emLen) {
            if ($em[0] !== "\x00") return false;
            $em = substr($em, 1);
        }
        $hLen = 32;
        $sLen = 32;
        if ($emLen < $hLen + $sLen + 2 || substr($em, -1) !== "\xbc") return false;
        $maskedDb = substr($em, 0, $emLen - $hLen - 1);
        $h = substr($em, $emLen - $hLen - 1, $hLen);
        $zeroBits = 8 * $emLen - $emBits;
        if ((ord($maskedDb[0]) >> (8 - $zeroBits)) !== 0) return false;
        $db = $maskedDb ^ self::mgf1($h, $emLen - $hLen - 1, 'sha256');
        $db[0] = chr(ord($db[0]) & (0xFF >> $zeroBits));
        $psLen = $emLen - $hLen - $sLen - 2;
        if (trim(substr($db, 0, $psLen), "\x00") !== '' || $db[$psLen] !== "\x01") return false;
        $salt = substr($db, -$sLen);
        return hash_equals($h, hash('sha256', str_repeat("\x00", 8) . hash('sha256', $input, true) . $salt, true));
    }

    private static function mgf1(string $seed, int $len, string $algo): string
    {
        $out = '';
        for ($i = 0; strlen($out) < $len; $i++) $out .= hash($algo, $seed . pack('N', $i), true);
        return substr($out, 0, $len);
    }

    private static function oaepDecode(string $em, string $algo): string
    {
        $hLen = strlen(hash($algo, '', true));
        $k = strlen($em);
        $mgf1 = static function (string $seed, int $len) use ($algo): string {
            $out = '';
            for ($i = 0; strlen($out) < $len; $i++) $out .= hash($algo, $seed . pack('N', $i), true);
            return substr($out, 0, $len);
        };
        $maskedSeed = substr($em, 1, $hLen);
        $maskedDb = substr($em, 1 + $hLen);
        $seed = $maskedSeed ^ $mgf1($maskedDb, $hLen);
        $db = $maskedDb ^ $mgf1($seed, $k - $hLen - 1);
        $sep = strpos($db, "\x01", $hLen);
        $valid = $em[0] === "\x00"
            && hash_equals(hash($algo, '', true), substr($db, 0, $hLen))
            && $sep !== false
            && trim(substr($db, $hLen, $sep - $hLen), "\x00") === '';
        if (!$valid) throw new FaydaConnectException('decryption_failed', 'Could not decrypt the content key.', 'Check encryptionKey is the key you registered.');
        return substr($db, $sep + 1);
    }

    /** @return array{0: OpenSSLAsymmetricKey, 1: ?string} */
    private static function readPrivateKey(mixed $key, string $label): array
    {
        $text = is_array($key) ? json_encode($key) : trim((string)$key);
        if (str_starts_with($text, '-----BEGIN')) {
            $k = openssl_pkey_get_private($text);
            if ($k === false) throw new FaydaConnectException('invalid_key', "The $label couldn't be read.", 'Use an unencrypted PEM private key or the private JWK.');
            return [$k, null];
        }
        $jwk = json_decode($text, true);
        if (isset($jwk['keys'])) {
            $withPrivate = array_values(array_filter($jwk['keys'], fn ($x) => isset($x['d'])));
            $jwk = $withPrivate[0] ?? $jwk['keys'][0] ?? null;
        }
        foreach (['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'] as $part) {
            if (empty($jwk[$part])) throw new FaydaConnectException('invalid_key', "The $label is missing '$part'.", 'Pass the private JWK (with d, p, q, dp, dq, qi) or a PEM private key.');
        }
        $der = self::seq(self::int("\x00") . implode('', array_map(fn ($p) => self::int(self::b64uDecode($jwk[$p])), ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'])));
        $pem = "-----BEGIN RSA PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END RSA PRIVATE KEY-----\n";
        $k = openssl_pkey_get_private($pem);
        if ($k === false) throw new FaydaConnectException('invalid_key', "The $label couldn't be read.");
        return [$k, $jwk['kid'] ?? null];
    }

    private static function publicKeyFromJwk(array $jwk): OpenSSLAsymmetricKey
    {
        $rsa = self::seq(self::int(self::b64uDecode($jwk['n'])) . self::int(self::b64uDecode($jwk['e'])));
        $algo = self::seq("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00"); // rsaEncryption, NULL
        $spki = self::seq($algo . "\x03" . self::len(strlen($rsa) + 1) . "\x00" . $rsa);
        $key = openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n");
        if ($key === false) throw new FaydaConnectException('invalid_key', "The provider's published key couldn't be read.");
        return $key;
    }

    private static function thumbprint(OpenSSLAsymmetricKey $key): string
    {
        $rsa = openssl_pkey_get_details($key)['rsa'];
        return self::b64u(hash('sha256', '{"e":"' . self::b64u($rsa['e']) . '","kty":"RSA","n":"' . self::b64u($rsa['n']) . '"}', true));
    }

    private static function len(int $n): string
    {
        if ($n < 0x80) return chr($n);
        $bytes = ltrim(pack('N', $n), "\x00");
        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    private static function int(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === '' || (ord($bytes[0]) & 0x80)) $bytes = "\x00" . $bytes;
        return "\x02" . self::len(strlen($bytes)) . $bytes;
    }

    private static function seq(string $content): string
    {
        return "\x30" . self::len(strlen($content)) . $content;
    }

    private static function b64u(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    private static function b64uDecode(string $text): string
    {
        $decoded = base64_decode(strtr($text, '-_', '+/') . str_repeat('=', (4 - strlen($text) % 4) % 4), true);
        if ($decoded === false) throw new FaydaConnectException('invalid_token', 'A value is not valid base64url.');
        return $decoded;
    }

    /** @return array{0:int,1:string} */
    private static function defaultHttp(string $method, string $url, array $headers, ?string $body): array
    {
        $context = stream_context_create(['http' => [
            'method' => $method,
            'header' => implode("\r\n", $headers),
            'content' => $body ?? '',
            'ignore_errors' => true,
            'timeout' => 15,
        ]]);
        $text = @file_get_contents($url, false, $context);
        if ($text === false) throw new FaydaConnectException('network_error', "Could not reach $url.", 'Check the authority setting and your network.');
        $status = 0;
        foreach ($http_response_header ?? [] as $line) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) $status = (int)$m[1];
        }
        return [$status, $text];
    }
}
