// Ready-to-paste code for each language, filled in with the institution's own values.

export const STACKS = [
  { key: 'dotnet', label: '.NET', file: '/connectors/ReadyLink.Connector.zip', fileLabel: 'Download the .NET connector' },
  { key: 'node', label: 'Node.js', file: '/connectors/fayda-connect.mjs', fileLabel: 'Download fayda-connect.mjs' },
  { key: 'php', label: 'PHP', file: '/connectors/FaydaConnect.php', fileLabel: 'Download FaydaConnect.php' },
  { key: 'other', label: 'Any language', file: null },
];

export function settings(c) {
  return JSON.stringify({
    authority: c.authority,
    discovery: `${c.authority}/.well-known/openid-configuration`,
    clientId: c.clientId,
    redirectUri: c.redirectUri,
    claims: c.claims,
    acrValues: c.acrs.join(' '),
    signingKeyFile: 'private-key.json',
  }, null, 2);
}

export function snippet(stack, c) {
  const claims = c.claims.map((x) => `"${x}"`).join(', ');
  const claimsJs = c.claims.map((x) => `'${x}'`).join(', ');
  const acr = c.acrs.join(' ');
  switch (stack) {
    case 'dotnet':
      return `// Add the ReadyLink.Connector project (no NuGet dependencies), then:
using ReadyLink.Connector;
using ReadyLink.Connector.Jose;

var fayda = new FaydaConnectClient(new FaydaConnectOptions
{
    Authority   = "${c.authority}",
    ClientId    = "${c.clientId}",
    RedirectUri = "${c.redirectUri}",
    SigningKey  = RsaJwk.Parse(File.ReadAllText("private-key.json")), // keep it in your secret store
    Claims      = new List<string> { ${claims} },
    AcrValues   = "${acr}",
}, new HttpClient());

// 1. Send the person to sign in. Keep 'signIn' on the server, keyed by signIn.State.
var signIn = await fayda.BeginSignInAsync();
return Results.Redirect(signIn.AuthorizationUrl);

// 2. On ${c.redirectUri}: look up the pending sign-in by the returned state, then:
var query = ctx.Request.Query.ToDictionary(q => q.Key, q => (string?)q.Value.ToString());
var result = await fayda.CompleteSignInAsync(query, signIn);
var name = result.GetClaim("name");   // verified details`;

    case 'node':
      return `// Node 18+. No npm packages needed.
import { readFileSync } from 'node:fs';
import { FaydaConnect } from './fayda-connect.mjs';

const fayda = new FaydaConnect({
  authority: '${c.authority}',
  clientId: '${c.clientId}',
  redirectUri: '${c.redirectUri}',
  signingKey: JSON.parse(readFileSync('private-key.json', 'utf8')), // keep it in your secret store
  claims: [${claimsJs}],
  acrValues: '${acr}',
});

// 1. Send the person to sign in. Keep 'signIn' on the server, keyed by signIn.state.
const signIn = await fayda.beginSignIn();
res.redirect(signIn.url);

// 2. On ${c.redirectUri}: look up the pending sign-in by req.query.state, then:
const result = await fayda.completeSignIn(req.query, signIn);
console.log(result.claims.name); // verified details`;

    case 'php':
      return `<?php
// PHP 8.1+ with the openssl extension. No Composer packages needed.
require 'FaydaConnect.php';
session_start();

$fayda = new FaydaConnect([
    'authority'   => '${c.authority}',
    'clientId'    => '${c.clientId}',
    'redirectUri' => '${c.redirectUri}',
    'signingKey'  => file_get_contents('private-key.json'), // keep it outside the web root
    'claims'      => [${claims.replaceAll('"', "'")}],
    'acrValues'   => '${acr}',
]);

// 1. Send the person to sign in.
$signIn = $fayda->beginSignIn();
$_SESSION['fayda'] = $signIn;
header('Location: ' . $signIn['url']);

// 2. On ${c.redirectUri}:
$result = $fayda->completeSignIn($_GET, $_SESSION['fayda']);
echo $result['claims']['name']; // verified details`;

    default:
      return `1. Read ${c.authority}/.well-known/openid-configuration for the endpoints.

2. Send the person to authorization_endpoint with:
   response_type=code
   client_id=${c.clientId}
   redirect_uri=${c.redirectUri}
   scope=openid profile
   state=<random>  nonce=<random>
   code_challenge=<base64url(SHA-256(verifier))>  code_challenge_method=S256
   acr_values=${acr}
   claims={"userinfo":{${c.claims.map((x) => `"${x}":{"essential":true}`).join(',')}}}

3. On ${c.redirectUri}, check state, then POST to token_endpoint (form-encoded):
   grant_type=authorization_code  code=<code>  redirect_uri=${c.redirectUri}
   client_id=${c.clientId}  code_verifier=<verifier>
   client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
   client_assertion=<JWT signed RS256 with your private key:
     iss=sub=${c.clientId}, aud=<token_endpoint>, jti=<random>, iat=now, exp=now+120>

4. Check the id_token (RS256, keys at jwks_uri): iss, aud=${c.clientId}, exp, nonce.

5. GET userinfo_endpoint with "Authorization: Bearer <access_token>".
   The reply is a signed JWT (encrypted first if you registered an encryption key).`;
  }
}
