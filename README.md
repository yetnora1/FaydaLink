# ReadyLink

A working prototype for KAMA challenge **FaydaVerse 02, "Institutions connected in days"**: a secure, self-service path that takes an Ethiopian financial institution from registration to go-live on Fayda sign-in, with ready-made connectors, a test sign-in service and answers in one place. The onboarding team handles the exceptions instead of every step.

> **Independent prototype for KAMA FaydaVerse 02. Not affiliated with Fayda or the National ID Program.** The test sign-in service only uses made-up people. ReadyLink starts empty: there is no demo or sample data.

## The idea in one line

Connecting usually runs as one long queue. ReadyLink runs **paperwork and technical setup side by side**, so an institution's developers build and test against a test sign-in service from day one while documents are reviewed. Go-live needs both tracks done, then one review.

## What's inside

| Part | Where | What it does |
|---|---|---|
| Portal | `src/ReadyLink.Portal` | ASP.NET Core 8: accounts, roles and two-step sign-in, the institution's guided journey, the onboarding team's queue and measures, administration, help, API. Plain HTML/CSS/JS front end in the look of the KAMA site (IBM Plex Sans, deep teal and mint), no build step. |
| Fayda connection console | Administration → Integration | Connects ReadyLink to the **real** Fayda eSignet: checks each environment (sandbox, production) against what it publishes, offers it to institutions, prepares each institution's registration details for Fayda and records the client IDs Fayda issues. Administrators only. Includes a real sign-in test with ReadyLink's own client, and read-only exports (records, pilot measures, change feed) with revocable tokens for FaydaVerse's partner portal. See [docs/INTEGRATION.md](docs/INTEGRATION.md) and [docs/PARTNER-PORTAL.md](docs/PARTNER-PORTAL.md). |
| NBE register | `src/ReadyLink.Portal/Domain/nbe-register.json` | All 153 financial institutions licensed by the National Bank of Ethiopia (32 banks, 18 insurers, 55 microfinance institutions, 6 capital goods finance companies, 21 payment system operators, 6 payment instrument issuers, 15 forex bureaus), from nbe.gov.et on 2 Dec 2026. Used only so institutions can pick themselves when registering. |
| Test sign-in service | `src/ReadyLink.Portal/Simulator` | Behaves like eSignet (OpenID Connect): authorization code + PKCE (S256), `private_key_jwt`, RS256 ID tokens, signed and optionally encrypted (RSA-OAEP-256 + A256GCM) user info. Every request is reported to the institution's connection test with a plain-language fix. |
| .NET connector | `src/ReadyLink.Connector` | Drop-in client, no NuGet dependencies. Like the Node and PHP connectors, it works unchanged against the test service and real Fayda, accepts RS256 and PS256 signatures (Fayda's sandbox has been seen signing with PS256), reads RSA-OAEP(-256) with A128/192/256GCM encrypted user info, handles language-tagged details (`name#en`) and has a built-in connection check. |
| Node.js connector | `connectors/node/fayda-connect.mjs` | Single file, no npm dependencies (Node 18+). |
| PHP connector | `connectors/php/FaydaConnect.php` | Single file, needs only the openssl extension (PHP 8.1+). |
| Sample Bank | `samples/ReadyLink.SampleBank` | Optional code sample: a small "open an account" app using the .NET connector. Nothing is created unless you run it. |
| Tests | `tests/ReadyLink.Tests`, `connectors/*/test.*` | 137 .NET tests (security, two-step sign-in, Fayda integration, real sign-in, exports and storage suites included) plus end-to-end checks for the Node and PHP connectors. |

## Run it

You need the [.NET 8 SDK](https://dotnet.microsoft.com/download).

```bash
dotnet run --project src/ReadyLink.Portal
# open http://localhost:5080
```

### First run: create the administrator

ReadyLink starts with no accounts. On first start it prints a one-time link in the console:

```
  No administrator yet. To create the first one, open this one-time link within 24 hours:

    http://localhost:5080/#/invite/…
```

Open it, choose a name, email and password, then set up two-step sign-in with an authenticator app (Google Authenticator, Microsoft Authenticator, Authy…) and save the recovery codes. If the link expires, restart ReadyLink for a new one. From **People**, the administrator invites onboarding reviewers. Institutions register themselves with **Create account**.

### Sample Bank (optional)

With the portal running, in a second terminal:

```bash
cd samples/ReadyLink.SampleBank
dotnet run -- register   # creates its key and its own portal account (secrets stay in App_Data)
dotnet run               # http://localhost:5090
```

### Tests

```bash
dotnet test                                     # 137 tests (set READYLINK_TEST_POSTGRES to include the PostgreSQL one)

# with the portal running:
node connectors/node/test.mjs http://localhost:5080
php connectors/php/test.php http://localhost:5080
```

The connector tests create test accounts in the portal they run against, so point them at a throwaway instance (for example one started with `Storage__Path=memory`), not at real data. On Windows, PHP needs `openssl.cnf` to *generate* keys; the PHP test finds the copy in PHP's `extras/ssl` folder, or set `OPENSSL_CONF`.

## Accounts and roles

| Role | Can do | Two-step sign-in |
|---|---|---|
| Institution user | See and work on their own organisation's connection only. The person who registers the organisation is its owner and invites colleagues. | Optional, from Account and security |
| Onboarding reviewer | See every institution, review documents, data requests and go-live, answer questions, see the measures. | Required |
| Administrator | Everything a reviewer can, plus manage people (invite, turn off, end sessions, reset links, reset two-step sign-in), the connection to the real Fayda service, and read the audit log. | Required |

- **One account per organisation.** Licensed institutions must be chosen from the NBE register (typing a registered name by hand is refused), and each can register only once; colleagues join by invite. Government agencies and other organisations register by name and are reviewed by a person.
- **Links instead of email.** ReadyLink does not send email. Invite and reset links are shown to the person who creates them, who sends them on. They work once and expire (invites after 3 days, resets after 24 hours). Only a SHA-256 hash of each link is stored.
- **Lost phone.** Sign in with a recovery code, or ask an administrator to reset two-step sign-in. Team members then set it up again at their next sign-in.

## Security

| Area | What ReadyLink does |
|---|---|
| Passwords | PBKDF2-HMAC-SHA256 with 600,000 iterations and a random salt. At least 12 characters; common passwords and passwords containing the email are refused (NIST SP 800-63B style). |
| Two-step sign-in | Time-based codes (RFC 6238) from an authenticator app, required for reviewers and administrators. Secrets are encrypted at rest; each code works once; 10 single-use recovery codes are stored as hashes. Between the password and the code, only a 10-minute encrypted ticket exists: no session, no access. |
| Sign-in | Five wrong passwords or codes lock the account for 15 minutes. Unknown emails and wrong passwords get the same answer and take the same time. Sign-in attempts are rate-limited per address. |
| Sessions | HttpOnly, SameSite=Strict cookies (Secure over https), 8-hour sliding expiry, 12-hour maximum. Every request re-checks the account: changing a password, turning an account off, resetting two-step sign-in or "sign out everywhere" ends sessions immediately. |
| Forged requests | Every API call that changes something needs an anti-forgery token (`X-CSRF-Token`). |
| Access control | Every endpoint has a role policy, and the service checks access again before reading any input. Another organisation's request answers "not found", exactly like a missing one. |
| Documents | Checked by their first bytes (PDF, PNG, JPG only, 10 MB max), file names cleaned, **encrypted at rest** with ASP.NET Core Data Protection, fingerprinted with SHA-256, and served only to the institution and the onboarding team. Every opening is audited. |
| Keys | The test service's signing key is stored encrypted. Data-protection keys are kept in `App_Data/keys`, protected with DPAPI on Windows. Institutions' private keys never reach the server. |
| Audit log | Sign-ins and sign-in steps (including failures and lockouts), account and two-step changes, invites, document uploads and openings, setup changes and every review decision, with time, person, organisation and address. |
| Browser | Strict Content Security Policy (no inline scripts or styles; fonts and the QR code library are served from the portal itself), no framing, no-referrer, nosniff, a restrictive Permissions-Policy, `no-store` on API responses. |
| Transport | https is required by default (redirect plus HSTS); only Development turns it off for localhost. |
| Outbound calls | The only call ReadyLink makes to the internet is an administrator's check of a Fayda environment: https only, public addresses only (checked after DNS), no redirects, 512 KB and 12 seconds at most, 6 checks a minute. |
| Abuse | Rate limits on sign-in, the API, the test sign-in service and environment checks; 12 MB request limit. |

## How it maps to the brief

The brief's pilot measures are computed live in the onboarding team's view:

| Brief's pilot measure | Where it comes from |
|---|---|
| Days from request to go-live, against 14 | Start and live times of each request, median and per institution, with the 14-day line drawn in. |
| Days spent in each onboarding stage | Every status change is recorded, so each step's time splits into *the institution's turn* and *waiting on the team*. |
| Share of requests complete the first time | Any "ask for changes" by the team counts against it. |
| Questions per partner, and how fast answered | Questions answered by help articles (suggested while typing) and by the team, with answer times. |

## Configuration

| Setting | Default | Meaning |
|---|---|---|
| `Storage:Postgres` or `DATABASE_URL` | not set | A PostgreSQL database for data, uploads and keys, as a `postgres://` URL or connection string. Takes the place of `Storage:Path`. |
| `Storage:Path` | `App_Data` next to the app | Folder for data, encrypted uploads and data-protection keys. `memory` keeps nothing on disk. **Back up `keys/` with the data**: without it, documents and two-step secrets can't be decrypted. |
| `Security:RequireHttps` | `true` (`false` in Development) | Redirect to https, send HSTS and mark cookies Secure. |
| `Security:RequireTwoFactorForTeam` | `true` | Reviewers and administrators must use two-step sign-in. |
| `Security:SignInsPerMinute` | `30` | Sign-in, sign-up, code and password attempts per minute from one address. |
| `Security:ApiRequestsPerMinute` | `600` | API calls per minute per person. |
| `Security:PasswordIterations` | `600000` | PBKDF2 iterations. |
| `Bootstrap:AdminEmail`, `AdminName`, `AdminPassword`, `AdminTotpSecret` | not set | Create this administrator at start-up if no account has the email. For hosts whose storage resets. Settings that break the password or key rules are refused and logged. |
| `Site:PublicUrl` | `RENDER_EXTERNAL_URL` when on Render | The public address used in the first-run setup link. |
| `PORT` | not set | Port to listen on, as hosts like Render set it. `--urls` or `ASPNETCORE_URLS` take precedence. |
| `Security:IntegrationChecksPerMinute` | `6` | Live checks of a Fayda environment per minute per administrator. |
| `Integration:AllowPrivateHosts` | `false` | Let those checks reach private network addresses (only for an eSignet inside your own network). |

Settings can also be given as environment variables, e.g. `Security__RequireHttps=true`.

To start over, stop ReadyLink and delete `src/ReadyLink.Portal/App_Data`.

## Deploying

One ASP.NET Core process, no database. The `Dockerfile` runs it as an unprivileged user, listens on `$PORT`, and keeps data in `/data`. Behind a TLS-terminating proxy, `X-Forwarded-*` headers are honoured, so https, cookies and the test service's issuer use the public address.

### Render (free demo)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/yetnora1/FaydaLink)

`render.yaml` sets up a free Docker web service. Render asks for four secret settings, which are never stored in the repository:

| Setting | Value |
|---|---|
| `Bootstrap__AdminEmail` | The administrator's email |
| `Bootstrap__AdminName` | Their name |
| `Bootstrap__AdminPassword` | At least 12 characters (the normal password rules apply) |
| `Bootstrap__AdminTotpSecret` | An authenticator key: at least 32 base32 characters. Leave it empty to set up the authenticator at each first sign-in. |

The free plan has no disk: the service sleeps after 15 minutes idle, and waking or redeploying starts it empty. The administrator above is recreated on every start, with the same password and authenticator codes.

**To keep everything on the free plan,** create a free PostgreSQL database (for example at neon.tech, or Supabase's *session pooler* address) and set `DATABASE_URL` in Render to its connection URL. ReadyLink creates its three tables on first start and keeps data, uploaded documents and encryption keys there.

### Anywhere with Docker

```bash
docker build -t readylink .
docker run -p 8080:8080 -v readylink-data:/data readylink
# then open the setup link printed in the log, or set the Bootstrap__* settings
```

## Prototype limits

- **No email.** Invite and reset links are shown on screen to be passed on by hand.
- **One instance.** Data is one JSON document in a folder or a PostgreSQL row, saved on every change. Rate limits, test sign-in transactions and pending real sign-in tests live in memory.
- **Example rules.** The document list and automatic-approval rules are examples; the real lists must come from FaydaVerse.
- **The test service follows public MOSIP eSignet documentation.** It never connects to Fayda. The Integration console checks real Fayda environments (`esignet.ida.fayda.et` passes). Real client IDs come from Fayda's partner portal and are recorded by hand. The real sign-in test is built and tested end to end against the test service, but needs one client ID for ReadyLink from FaydaVerse before it can run against Fayda. Fayda's user-info encryption algorithm must be confirmed with FaydaVerse.

## Folder map

```
src/ReadyLink.Portal/
  Domain/        stages, catalog, the NBE register
  Security/      passwords, two-step codes, accounts, sessions, audit log, security setup, guarded outbound HTTP
  Services/      onboarding rules and state, metrics, help articles, the Fayda integration
  Simulator/     the test sign-in service
  Data/          JSON store
  Api/           HTTP endpoints and connector downloads
  wwwroot/       the web pages (ES modules, self-hosted IBM Plex Sans, vendored QR library)
src/ReadyLink.Connector/          .NET connector (JOSE: JWK, JWS, JWE, PKCE)
connectors/node, connectors/php   single-file connectors and their tests
docs/INTEGRATION.md               connecting to the real Fayda service, for administrators and developers
docs/PARTNER-PORTAL.md            exports and hand-over to FaydaVerse's partner portal
samples/ReadyLink.SampleBank      optional demo app using the .NET connector
tests/ReadyLink.Tests             xUnit tests, including the security, two-step and integration suites
```
