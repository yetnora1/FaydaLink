# Connecting to the real Fayda service

> **Independent prototype for KAMA FaydaVerse 02. Not affiliated with Fayda or the National ID Program.** Fayda's settings below are what its public discovery document publishes; confirm them with FaydaVerse.

ReadyLink has two ways in to Fayda sign-in (MOSIP eSignet, OpenID Connect):

| | Test service | Real Fayda (sandbox, production) |
|---|---|---|
| Address | `https://<your ReadyLink>/sim` | The issuer FaydaVerse gives you, e.g. `https://esignet.ida.fayda.et` |
| Who signs in | Made-up test people | Real people with their own Fayda ID |
| Client ID | Issued by ReadyLink when the test app is registered | Issued by Fayda after the app is registered in Fayda's partner portal |
| Signing key | The institution's key | **The same key** |
| Code | The connectors below | **The same code**: only the authority and client ID change |

Institutions build and test against the test service from day one. Once an administrator has checked a real environment and offered it, it appears as a tab next to the test service on each institution's testing page, with the real addresses, that institution's client ID and ready-to-paste code.

## What Fayda publishes

Read from `https://esignet.ida.fayda.et/.well-known/openid-configuration` on 2 Dec 2026. Whether this host is the sandbox or the production service isn't stated publicly: **confirm with FaydaVerse before offering it.** (`esignet.oracle1.fayda.et` answered 502 on the same day.)

| Setting | Value |
|---|---|
| Issuer | `https://esignet.ida.fayda.et` |
| Sign-in page | `https://esignet.ida.fayda.et/authorize` |
| Token | `https://esignet.ida.fayda.et/v1/esignet/oauth/v2/token` |
| User info | `https://esignet.ida.fayda.et/v1/esignet/oidc/userinfo` |
| Public keys | `https://esignet.ida.fayda.et/.well-known/jwks.json` |
| Pushed requests (PAR) | `https://esignet.ida.fayda.et/v1/esignet/oauth/par` |
| Client authentication | `private_key_jwt`, RS256 |
| PKCE | `S256` |
| Sign-in methods (`acr_values`) | `mosip:idp:acr:generated-code` (one-time code), `static-code`, `linked-wallet`, `biometrics` |
| Details (`claims`) | `name`, `address`, `gender`, `birthdate`, `picture`, `email`, `phone_number`, `nationality`, `individual_id` |
| Languages | `en` (claims may arrive language-tagged, e.g. `name#en`) |
| Encrypted user info | alg `RSAXXXXX` (a placeholder in the published document), enc `A128GCM` |
| Subject type | `pairwise`: each app gets its own identifier for a person |

## For the administrator: the Integration console

**Administration → Integration** (administrators only, with two-step sign-in). It uses a gold theme, like the rest of administration, so it's always clear when you're there.

### 1. Check an environment

Enter the issuer address and press **Save and check**. ReadyLink reads the discovery document and the public keys, then checks everything the connectors rely on:

| Check | Passes when |
|---|---|
| Discovery document | It answers within 12 seconds with JSON, without redirecting |
| Issuer | The document names exactly the address you entered (otherwise tokens would be refused) |
| Secure endpoints | Sign-in, token, user-info and key addresses all use https |
| Client authentication | `private_key_jwt` with RS256 is accepted |
| PKCE | `S256` is supported |
| Authorization code flow | `response_type=code` is supported |
| Signed tokens | ID tokens are signed with RS256 |
| Identity details | name, birthdate, gender and phone number are offered (warning only) |
| Sign-in methods | At least one of ReadyLink's methods is offered (warning only) |
| Encrypted details | The connectors can read the advertised algorithms (warning only). Fayda's `RSAXXXXX` shows here: confirm the real value before institutions turn on encryption. |
| Signing keys | At least one RSA key is published |
| Clock | This server's clock is within 30 seconds of Fayda's |

The check is limited on purpose. It reads only public documents, over https, with no keys or personal data. It refuses private, local and link-local addresses (checked after DNS, so a public name can't point inside your network), doesn't follow redirects, reads at most 512 KB and stops after 12 seconds. Each administrator can run 6 checks a minute.

### 2. Offer it to institutions

**Offer to institutions** only works after a passing check of the current address. Changing the address hides the environment again until a new check passes. A failed check also hides it.

### 3. Register each institution with Fayda

In **Client IDs from Fayda**, use **Copy** or **Download** under *Registration details*. You get what Fayda's partner portal needs, using the field names of eSignet's client registration API:

```json
{
  "clientName": "Abay Mobile",
  "organisation": "Abay Bank",
  "publicKey": { "kty": "RSA", "n": "…", "e": "AQAB", "kid": "…", "use": "sig", "alg": "RS256" },
  "redirectUris": ["https://app.abay.example/fayda/callback"],
  "userClaims": ["name", "birthdate", "phone_number"],
  "authContextRefs": ["mosip:idp:acr:generated-code"],
  "grantTypes": ["authorization_code"],
  "clientAuthMethods": ["private_key_jwt"],
  "userinfoEncryptionKey": null
}
```

It contains only public information. Institutions' private keys never reach ReadyLink. Production return addresses are used once the institution has entered them for the go-live review; before that, its test addresses are used.

### 4. Record the client ID

Paste the client ID Fayda issues under the right environment (letters, digits and `- _ . ~` only; one institution per client ID). The institution sees it on its testing page straight away, and the change is added to its timeline. Every check, environment change and client ID change is in the **Audit log** under *Fayda connection*.

### 5. Prove it with a real sign-in

Under *Real sign-in test* in an environment that passed its check:

1. **Create ReadyLink's key.** ReadyLink makes its own RSA-2048 key pair for this environment; the private half is stored encrypted.
2. **Register ReadyLink with Fayda** using *Copy details*. They hold ReadyLink's public key and its return address, `https://<your ReadyLink>/integration/callback/<environment>`.
3. **Paste the client ID** Fayda issues for ReadyLink.
4. **Sign in with Fayda** using your own Fayda ID. ReadyLink runs the whole flow with the .NET connector: PKCE, signed client assertion, token, ID token and user-info checks.

Only the outcome and the *names* of the details Fayda returned are kept, never their values. Each test can be completed once, within 10 minutes. The return from Fayda doesn't need your session cookie: the single-use state ties it to the administrator who started it.

## For the institution's developers: switching over

Change two settings: the **authority** and the **client ID**. Keep the same signing key. The connector reads every endpoint from the discovery document.

```csharp
// .NET (ReadyLink.Connector)
var fayda = new FaydaConnectClient(new FaydaConnectOptions
{
    Authority   = "https://esignet.ida.fayda.et",          // from your testing page
    ClientId    = "<client ID issued by Fayda>",
    RedirectUri = "https://app.your-bank.example/fayda/callback",
    SigningKey  = RsaJwk.Parse(secretStore.Get("fayda-private-key")),
    Claims      = new List<string> { "name", "birthdate", "phone_number" },
    AcrValues   = "mosip:idp:acr:generated-code",
    ClaimsLocales = "en",
}, httpClient);

foreach (var check in await fayda.CheckAsync())          // run once at start-up or from a health page
    Console.WriteLine($"{(check.Ok ? "ok  " : "FAIL")} {check.Name}: {check.Detail}");

var name = result.GetClaim("name", "en");                // falls back to name#en when there is no plain "name"
```

```js
// Node.js 18+ (fayda-connect.mjs)
const fayda = new FaydaConnect({
  authority: 'https://esignet.ida.fayda.et',
  clientId: process.env.FAYDA_CLIENT_ID,
  redirectUri: 'https://app.your-bank.example/fayda/callback',
  signingKey: JSON.parse(process.env.FAYDA_PRIVATE_KEY),
  claims: ['name', 'birthdate', 'phone_number'],
  claimsLocales: 'en',
});
console.table(await fayda.check());
```

```php
// PHP 8.1+ (FaydaConnect.php)
$fayda = new FaydaConnect([
    'authority' => 'https://esignet.ida.fayda.et',
    'clientId' => getenv('FAYDA_CLIENT_ID'),
    'redirectUri' => 'https://app.your-bank.example/fayda/callback',
    'signingKey' => getenv('FAYDA_PRIVATE_KEY'),
    'claims' => ['name', 'birthdate', 'phone_number'],
    'claimsLocales' => 'en',
]);
foreach ($fayda->check() as $c) echo ($c['ok'] ? 'ok   ' : 'FAIL ') . "{$c['name']}: {$c['detail']}\n";
```

What the connectors send and check on every sign-in:

- **Sign-in request:** `response_type=code`, `scope=openid profile`, `client_id`, `redirect_uri`, `state`, `nonce`, `code_challenge` (S256), `acr_values`, `claims` (the details you were approved for), `claims_locales` and `ui_locales` when set.
- **Token request:** `grant_type=authorization_code`, the `code`, `code_verifier`, and a `client_assertion` signed RS256 with your private key: `iss` = `sub` = your client ID, `aud` = the token address, a unique `jti`, `iat`, and `exp` two minutes later.
- **Checks:** the ID token's signature against Fayda's published keys (RS256, or PS256, which Fayda's sandbox has been seen using despite listing RS256), `iss`, `aud`, `exp`, `nonce` and `state`; the user info's signature; then decryption if you registered an encryption key. Any other algorithm, including `none`, is refused.
- **Encrypted user info:** RSA-OAEP-256 or RSA-OAEP, with A128GCM, A192GCM or A256GCM. All three connectors have been tested decrypting both key-wrapping algorithms and Fayda's advertised A128GCM, and refusing tampered tokens.

Real sign-ins use real people's identities. Test with your own staff, ask only for the details you were approved for, and keep the private key in a secret store, not in code.

## Console API

All endpoints need an administrator session and the `X-CSRF-Token` header for changes.

| Method and path | Body | Does |
|---|---|---|
| `GET /api/admin/integration` | | Environments, last checks, institutions with registration details and client IDs |
| `PUT /api/admin/integration/environments/{sandbox\|production}` | `{ "issuer": "https://…", "enabled": true }` (either field) | Save the issuer and/or offer or hide the environment |
| `POST /api/admin/integration/environments/{id}/check` | | Run the live check (6 a minute) |
| `PUT /api/admin/integration/credentials/{requestId}/{environmentId}` | `{ "clientId": "…", "note": "…" }` | Record the client ID Fayda issued |
| `DELETE /api/admin/integration/credentials/{requestId}/{environmentId}` | | Remove it |

Institutions get the offered environments and their own client IDs in `GET /api/requests/{id}` under `fayda`.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `Integration:AllowPrivateHosts` | `false` | Let checks connect to private network addresses, for an eSignet running inside your own network. Leave it off otherwise. |
| `Security:IntegrationChecksPerMinute` | `6` | Live checks per minute per administrator. |

## Not yet proven

- The live check has been run against `esignet.ida.fayda.et` and passes. The real sign-in test is built and tested end to end against the test service, but **no sign-in with a real Fayda client ID has been done yet**: that needs one client ID for ReadyLink from FaydaVerse.
- Registering an app with Fayda is a hand-off through Fayda's partner portal. ReadyLink prepares the details but doesn't call Fayda's registration API.
- Fayda's real user-info encryption algorithm is unknown until FaydaVerse confirms it. Until then, institutions should leave encryption off for the real service.
