# Working with FaydaVerse's partner portal

> **Independent prototype for KAMA FaydaVerse 02. Not affiliated with Fayda or the National ID Program.**

FaydaVerse already runs a partner portal (partner.fayda.et), where partners register, are reviewed and manage their credentials and certificates. ReadyLink doesn't replace it. It sits in front of it: a guided, self-service path that gets an institution ready (documents, data request, keys, a working test sign-in), so the portal receives complete, checked requests.

This page describes how the two connect today, and what is left for the immersion.

## What ReadyLink hands over

| Hand-over | How | Who uses it |
|---|---|---|
| Registration details per institution | Integration console: **Copy** or **Download** under *For Fayda* | FaydaVerse staff registering the partner |
| All onboarding records | `GET /api/export/requests` (JSON) | The partner portal, a data warehouse |
| The four pilot measures, one row per institution | `GET /api/export/measures.csv` | Pilot reporting, spreadsheets |
| Changes since a moment | `GET /api/export/events?since=…` | Systems that poll for new stage changes |
| Client IDs Fayda issued | Recorded in the console; included in the records export | Institutions see them at once |

### Registration details

Each institution's registration details have two parts:

- **The OIDC client:** `clientName`, `publicKey` (JWK), `redirectUris`, `userClaims`, `authContextRefs`, `grantTypes`, `clientAuthMethods`. These are the field names of eSignet's client registration API.
- **`partnerPortal`:** the organisation fields the partner portal asks for: `org_name`, `org_type`, `registration_number`, `tax_id`, `establishment_legislation_no`, `legal_contact_name`, `legal_contact_phone`, `technical_contact_name`, `technical_contact_phone`, `technical_contact_email`, `use_case`, `organization_description`, `redirect_url`, `website`, `address`.

The `partnerPortal` field names come from the partner portal's public web code, not from published documentation. Confirm them with FaydaVerse before automating anything. Empty values are details the institution hasn't given yet.

## Access for other systems

Exports are read-only. People use them with an administrator session (the download links in the console). Systems use an **export token**:

1. In **Administration**, then **Integration**, then **Exports**, enter what the token is for and choose **Create token**.
2. Copy it at once: it's shown only this time. ReadyLink keeps only a SHA-256 hash.
3. Send it as a bearer token:

```bash
curl -H "Authorization: Bearer rlx_…" https://your-readylink/api/export/requests
curl -H "Authorization: Bearer rlx_…" "https://your-readylink/api/export/events?since=2026-12-01T00:00:00Z"
```

Revoke a token in the same place, and anything using it stops working at once. There can be at most 10 tokens, each one's last use is shown, and creating or revoking a token is recorded in the audit log.

### The records export

```json
{
  "exportedAt": "2026-12-02T13:00:00Z",
  "baselineDays": 14,
  "requests": [{
    "id": "rq-…", "createdAt": "…", "liveAt": null, "daysToLive": null,
    "institution": { "name": "Abay Bank", "type": "Bank", "nbeRegisterId": "abay-bank-s-c", "useCase": "…",
                     "contact": { "name": "…", "email": "…" }, "technicalContact": { "name": "…", "email": "…" } },
    "stages": [{ "stage": "Documents", "status": "WaitingOnTeam", "startedAt": "…", "completedAt": null,
                 "institutionDays": 0.4, "teamDays": 1.1 }],
    "dataAccess": { "claims": ["name", "birthdate"], "authMethods": ["otp"], "decision": "AutoApproved" },
    "signingKeyId": "…", "testClientId": "…", "faydaClientIds": { "sandbox": "…" },
    "timesSentBack": 0,
    "questions": { "asked": 2, "answeredByArticles": 1, "answeredByTeam": 1, "medianTeamAnswerHours": 3.5 }
  }]
}
```

It never includes uploaded documents, passwords, two-step secrets or anyone's private key.

### The event feed

Events are sorted oldest first, up to 1,000 per call. Each one is either a stage change (`"type": "stage"`, with `stage` and `status`) or a timeline entry (`"type": "timeline"`, with `text`). Pass the `next` value back as `since` to fetch only what's new.

## Left for the immersion

These need FaydaVerse's systems or decisions, so they can't be finished from outside:

1. **Confirm the field mapping** with the partner portal team, then choose: push to its API, have it pull these exports, or keep the copy-and-paste hand-over.
2. **One client ID for ReadyLink itself** in the sandbox. The console's *Real sign-in test* then proves the whole path with a real Fayda ID. Its registration details are ready to copy.
3. **The real lists:** documents, approval policy per institution type, and anonymised partner questions to turn into help articles.
4. **The EthSwitch route.** Banks link accounts through VeriFayda 2 at EthSwitch, per the National Bank's December 2025 statement. Agree how ReadyLink shows that route next to eSignet sign-in.
