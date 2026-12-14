# better-auth: the phone-number plugin uses an unvalidated, caller-chosen identifier as the verification store key

> **TL;DR** — `better-auth` keeps every short-lived secret (magic-link tokens, OAuth state, password-reset
> tokens, email OTPs, 2FA codes, SIWE nonces, phone OTPs) as rows in one `verification` store, each keyed by
> a single string. The 1.7.7 fix for CVE-2026-114607 (GHSA-965c-763c-88jm) gave two purposes a namespace
> prefix (`magic-link:`, `auth-state:`); the phone-number plugin never got one, and the value it uses as the
> key is the caller-supplied `phoneNumber` — "by default any string is accepted". The phone-OTP verifier's
> entire check is `consumed.value.split(":")[0]`, with no purpose check. An unauthenticated caller therefore
> chooses the storage key: it can destroy another user's pending record, satisfy the OTP check for a purpose
> whose stored value format is known, or — where the application enables `signUpOnVerification` — mint a real
> session on a new account the server marks `phoneNumberVerified: true`, with no SMS. CWE-653 (also CWE-287);
> **CVE-2026-141323** (VulnCheck), published 2026-12-01.

This is the technical report filed to the vendor as the private advisory **GHSA-pfmv-c62q-3v6x** (2026-10-30,
closed without publishing) and submitted to VulnCheck's CNA intake (2026-12-01), reproduced here unchanged
except for this header. The vulnerability is patched in 1.7.16 and publicly disclosed, so this carries no
embargo.

The body below is the October 30 report, so its present-tense status statements — "the complete fix is an
open pull request", "the prerelease line is also unfixed", the `<= 1.7.14` affected field — describe the state
at that date. The plugin was fixed in **1.7.16** (commit `f25081ac`, PR #12198, 2026-11-03), which derives the
verification key through `phoneNumberOTPIdentifier(phoneNumber)` and namespaces the codes; VulnCheck's
CVE-2026-141323 records the affected range as `>= 1.2.6-beta.8, < 1.7.16`. The separate curated note at
[`../CVE-2026-141323.md`](../CVE-2026-141323.md) summarizes the finding with the fixed-version facts and sets
out how it relates to the vendor's own advisory GHSA-q747-mqgr-4gh7.

| | |
|---|---|
| **Supplier** | better-auth |
| **Product** | npm `better-auth` and the scoped packages `@better-auth/sso`, `@better-auth/passkey`, `@better-auth/oauth-provider`, `@better-auth/electron` (shared `verification` store) |
| **Affected** | `>= 1.2.6-beta.8, < 1.7.16` (CVE-2026-141323 range). Runtime-confirmed against the published npm tarball **`better-auth@1.7.14`** (the stable latest at report time); the prerelease line through `1.8.0-beta.3` shares the same `routes.ts` blob |
| **Patched** | 1.7.16 (stable); 1.8.0-beta.5 (prerelease line) |
| **Vulnerability type** | Improper Isolation or Compartmentalization (CWE-653); Improper Authentication (CWE-287) |
| **Affected component / code path** | `plugins/phone-number/routes.ts` — identifier at `:132`, `:291`, `:739`; verifier `split(":")[0]` at `:904-957`; custom-verifier delete at `:356` |
| **Precondition** | None for variants B / B′ (unauthenticated, no victim session). Variant C needs the application to set `signUpOnVerification`. Variant A acts on the attacker's own session |
| **Severity** | CVSS 3.1 **6.5** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L` (VulnCheck, as published); **8.2** `C:N/I:H/A:L` argued in the report below |
| **Credit** | soovwv (finder) |

---

### Summary

`better-auth` stores every short-lived secret — magic-link tokens, OAuth state, password-reset tokens,
email OTPs, 2FA codes, SIWE nonces, phone OTPs — as rows in one `verification` store, keyed by a single
string, the *identifier*.

In **1.7.7** the purpose-isolation fix for CVE-2026-114607 (GHSA-965c-763c-88jm) gave two purposes a
namespace prefix: `magic-link:` and `auth-state:`. **The phone-number plugin did not get one**, and the
value it uses as the identifier is the caller-supplied `phoneNumber` string, unvalidated. The attacker
therefore chooses the storage key, and the phone-OTP verifier performs no purpose check on what it finds
there.

Three consequences, all reproduced against the published `better-auth@1.7.14`:

- **Unauthenticated, two requests, no brute force** — where the application enables
  `signUpOnVerification` (the documented way to offer phone sign-up), an anonymous caller turns any
  verification record it legitimately holds into a **real session on a newly created account that the
  server marks `phoneNumberVerified: true`**. With the `siwe` plugin that is `POST /siwe/nonce` with an
  empty body followed by one `POST /phone-number/verify`: no email, no account, no SMS, nothing.
- **Unauthenticated** — an attacker who knows a victim's email address can consume or destroy that
  user's pending verification record (sign-in OTP, email verification, password reset, email change) in
  **two requests**, whatever the attempt budget is. For purposes whose stored value is JSON, the expected
  code is computable from the format, so the check can be *passed* rather than merely failed.
- **Authenticated** — an attacker can set `phoneNumberVerified = true` on their own account without any
  SMS, by presenting a verification value they legitimately hold.

Line numbers below are from the `v1.7.14` tag (commit `a936663`), and paths are relative to the
monorepo root unless the row names a package.

On severity, so the per-variant vectors below do not read as inconsistent: the overall vector takes the
worst value on each axis across the variants, which is `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L`
(**8.2**) — `I:H` from C, where an unauthenticated caller obtains a session on an account the server
marks phone-verified, and `A:L` from B, where a targeted user's pending OTP, email-verification and
password-reset records can be destroyed on demand. I have deliberately not written `A:H`: the loss is of
specific records and the recovery channel for chosen users, repeatable but not a denial of the service
itself. `A:H` would score 9.1 and I do not think this reaches it; variant C on its own is `A:N` (7.5).
`PR:N` rests on a measurement, not on a reading: variants B and C were driven with **no cookie
header at all** and still returned `200` with a session cookie set and a new user row
(`repro/evidence/repro-2-reach.txt`, `repro-3-verifyotp.txt`). **Variant A alone is `PR:L`**, since it
acts on the attacker's own logged-in account, so where a passage below describes an authenticated
attacker it is describing A, not the overall vector.

Given that, the arithmetic is checkable against your own scale rather than mine.
`repro/evidence/cvss31.py` implements the v3.1 Base equations and runs them over your own advisory
list. The population matters, so here is the query rather than just the count: the **37 advisories in
`repos/better-auth/better-auth/security-advisories`**, which carry a v3.1 vector on 37/37 and a
vendor-entered v4 vector on none. (A package-scoped query, `advisories?affects=better-auth`, returns a
27-entry subset — it drops the `@better-auth/*` scoped packages — and that endpoint also fills in a
`cvss_severities.cvss_v4` of GitHub's own computing on 11 of them. Those are not values you entered,
which is why the repository list is the right population for "this project scores in v3.1".)

**My implementation reproduces the published score on all 37** — including `GHSA-965c-763c-88jm` at
9.1 and all **seven you have published with `A:L`** (8.3, 8.3, 8.3, 7.6, 7.3, 7.1, 8.6). The check runs
with a negative control attached: dropping the `1.08` factor that the Base equation applies when
`Scope: Changed` makes exactly the five `S:C` advisories disagree, which is how I know the agreement is
not an artefact of a calculator that rounds everything into place. This report's vector is `S:U`, and so
are all seven `A:L` advisories, so the comparison below stays inside one scope branch.

One of the seven shares this report's entire impact triple and differs in exactly one metric.
`GHSA-4vcf-q4xf-f48m` — "Any signed-in user can delete other users' passkeys", in
`@better-auth/passkey`, a different package in the same advisory list and so a sample of your scoring
practice rather than of this plugin — is `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L`, published at 7.1.
Raising `PR:L` to `PR:N`, because here no sign-in is required at all, gives 8.2.

I will state the other edge of that comparison myself, because it is the first thing a triager who
disagrees with me will find: if you read this as `PR:L`, the same anchor puts it at **7.1**, not 8.2.
That is why the privilege metric is argued from the request transcripts above and not from the anchor.
The anchor settles the arithmetic; it does not settle `PR`.

### The divergence

Every other purpose namespaces its identifier. The phone-number plugin does not.

| Purpose | Identifier | Namespaced |
|---|---|---|
| password reset | `` `reset-password:${token}` `` — `api/routes/password.ts:134` | yes |
| delete account | `` `delete-account-${token}` `` — `api/routes/update-user.ts:512` | yes |
| OAuth state | `` `auth-state:${state}` `` — `src/state.ts:47` | yes (added by the 1.7.7 fix) |
| magic link | `` `magic-link:${storedToken}` `` — `plugins/magic-link/index.ts:180` | yes (added by the 1.7.7 fix) |
| one-time token | `` `one-time-token:${storedToken}` `` — `plugins/one-time-token/index.ts:112` | yes |
| SIWE | `` `siwe:${nonce}` `` — `plugins/siwe/index.ts:45,80` | yes |
| 2FA OTP / attempts | `` `2fa-otp-${key}` `` / `` `2fa-attempts-${cookie}` `` — `plugins/two-factor/otp/index.ts:222`, `verify-two-factor.ts:145` | yes |
| trusted device | `` `trust-device-${random32}` `` — `plugins/two-factor/verify-two-factor.ts:114` | yes |
| email OTP | `` `${type}-otp-${email}` `` — `plugins/email-otp/utils.ts:8` | yes |
| **phone OTP** | **`phoneNumber`** — `plugins/phone-number/routes.ts:132`, **`ctx.body.phoneNumber`** — `:291` | **no** |
| **phone password reset** | **`` `${ctx.body.phoneNumber}-request-password-reset` ``** — `:739` | suffix only |

The identifier is unconstrained:

```ts
// plugins/phone-number/routes.ts:385
phoneNumber: z.string().meta({ description: 'Phone number to verify. Eg: "+1234567890"' }),
```

The plugin's own type documentation says so outright:

```ts
// plugins/phone-number/types.ts:66-68
/**
 * Function to validate phone number
 *
 * by default any string is accepted
 */
```

"any string" is not only accepted as a phone number, it is accepted as the storage key. And validation
is optional *and* only on the send path:

```ts
// plugins/phone-number/routes.ts:276 — and identically at :98
if (opts.phoneNumberValidator) { ... }     // types.ts:70 declares it `phoneNumberValidator?:`
```

`phoneNumberValidator` is **never invoked on the verify path**, so even a configured validator does not
constrain the lookup key.

The verifier reads back by that key with no purpose check:

```ts
// plugins/phone-number/routes.ts:904-957  (verifyPhoneNumberOTP)
const existing = await ctx.context.internalAdapter.findVerificationValue(identifier);
...
const consumed = await ctx.context.internalAdapter.consumeVerificationValue(identifier);
const [otpValue, rawAttempts] = consumed.value.split(":");
...
if (otpValue !== providedCode) {
    await ctx.context.internalAdapter.createVerificationValue({
        value: `${otpValue}:${attempts + 1}`,      // writes back ONLY the part before the first ':'
        identifier,
        expiresAt: consumed.expiresAt,
    });
    throw ...INVALID_OTP;
}
```

`consumed.value.split(":")[0]` is the entire comparison. `consumeVerificationValue` applies no
adapter-level filter — identifier string equality is the whole test.

For contrast, this is how magic-link defends itself after the same fix — a prefix **plus** a typed record
check, with the threat model stated in the comment:

```ts
// plugins/magic-link/index.ts:161-169
// Require the exact record shape even if a custom identifier hasher maps
// different verification purposes to the same storage key.
const magicLinkRecordSchema = z.object({
    type: z.literal("magic-link"),
    email: z.email(),
    name: z.string().optional(),
}).strict();
```

The phone-number plugin has neither layer.

### C. Unauthenticated: a session on an account the server believes has a verified phone

Proposed vector for this variant:
`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N` (7.5) ·
`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N`

With `updatePhoneNumber` falsy the handler does not stop at a flag. It looks up the user by the
caller's string, and then **mints a session and sets the cookie**:

```ts
// plugins/phone-number/routes.ts:589-669
let user = await ctx.context.adapter.findOne<UserWithPhoneNumber>({
    model: "user",
    where: [{ value: ctx.body.phoneNumber, field: opts.phoneNumber }],   // the caller's string
});
if (!user) {
    if (opts?.signUpOnVerification) {
        user = await ctx.context.internalAdapter.createUser({
            ...additionalFields,
            email: opts.signUpOnVerification.getTempEmail(ctx.body.phoneNumber),
            [opts.phoneNumber]: ctx.body.phoneNumber,
            [opts.phoneNumberVerified]: true,          // :623 — verified, with no SMS
        }, { method: "phone-number" });
    }
} else {
    user = await updateUser(user.id, { [opts.phoneNumberVerified]: true });   // :639
}
...
if (!ctx.body.disableSession) {
    const session = await ctx.context.internalAdapter.createSession(user.id);   // :659
    await setSessionCookie(ctx, { session, user });
    return ctx.json({ status: true, token: session.token, user: ... });
}
```

`signUpOnVerification` is the documented mechanism for phone sign-up
(`docs/content/docs/plugins/phone-number.mdx:143-167`), and `getTempEmail` is the example given there,
`` `${phoneNumber}@my-site.com` ``. Measured with exactly that configuration:

```
POST /api/auth/siwe/nonce            {}                      -> 200 {"nonce":"acdcb719c0a228857b46a600"}
POST /api/auth/phone-number/verify   (no cookie)
{ "phoneNumber": "siwe:acdcb719c0a228857b46a600", "code": "acdcb719c0a228857b46a600" }

-> 200
   token : b7n165KlKn66N3i56zCrfWRfAA6dq6vn            <- a real session, cookie set
   user  : { "email": "siwe:acdcb719c0a228857b46a600@my-site.com",
             "phoneNumber": "siwe:acdcb719c0a228857b46a600",
             "phoneNumberVerified": true }
   users in the table before / after : 1 / 2
   phone sendOTP calls               : 0
```

`GET /get-session` with that cookie returns the account. The same works from an email OTP the attacker
requested for **their own** address (`sign-in-otp-attacker@evil.test`), and the negative control on the
same path — one wrong code — returns `400 INVALID_OTP` and creates no user.

So on an application that uses `signUpOnVerification`, the phone-verification gate is not a gate. The
whole point of that gate is cost and uniqueness: one SMS, one number, one account. Here an anonymous
caller mints accounts the application believes are phone-verified, for free, with no number at all, and
is signed in to each one. Anything downstream that trusts `phoneNumberVerified` — trust tiers,
anti-abuse quotas, "verified users only" — is reading a value the server set without evidence.

Two bounds on this, both measured:

- The created user's `phoneNumber` **is** the caller's string, so the attacker cannot choose a
  presentable number this way; `updatePhoneNumber` afterwards is limited to values no one holds
  (`:555`), and still requires a record at the new string.
- Fields the caller adds to the body reach `parseUserInput(..., "create")` on this path, because the
  body schema ends in `.and(z.record(z.string(), z.any()))` (`:417`). An **application-declared**
  `user.additionalFields` entry that leaves `input` at its default is written from the request
  (measured: `plan: "enterprise"` landed on the created user). better-auth's own sensitive fields are
  **not** affected — the admin plugin declares `role`, `banned`, `banReason`, `banExpires` with
  `input: false` (`plugins/admin/schema.ts`) and the request is rejected with
  `400 FIELD_NOT_ALLOWED`. This part is independent of the identifier flaw — the ordinary phone
  sign-up flow reaches the same line — so I report it as an adjacent observation, not as this
  report's impact.

### B. Unauthenticated: consume or destroy another user's record

`getSessionFromCtx` is called only *inside* the `updatePhoneNumber` branch
(`plugins/phone-number/routes.ts:540-541`). With that flag falsy, an unauthenticated request reaches
`verifyPhoneNumberOTP` directly. Email-OTP identifiers are fully predictable from an email address —
`${type}-otp-${email}` with `type` in `{email-verification, sign-in, forget-password, change-email}`.

Reproduced with no cookie attached:

```
code issued to the victim:        472786
identifier guessed by attacker:   sign-in-otp-victim@corp.test
  wrong attempt 1: 400 INVALID_OTP
  wrong attempt 2: 400 INVALID_OTP
  wrong attempt 3: 400 INVALID_OTP
  wrong attempt 4: 403 TOO_MANY_ATTEMPTS        <- record deleted
victim signs in with the correct code: 400 {"message":"Invalid OTP","code":"INVALID_OTP"}
```

**Two requests are enough, and the attempt budget does not bound it.** `consumeVerificationValue`
removes *every* row under the identifier and `verifyPhoneNumberOTP` recreates only the one it read
(`:950-956`), so adding a row first and then failing once deletes the victim's row outright:

```
rows at sign-in-otp-victim@corp.test                         : ["996168:0"]        <- victim's code
request 1  POST /phone-number/send-otp {phoneNumber: <that identifier>}
rows                                                         : ["996168:0","351741:0"]
request 2  POST /phone-number/verify   {code: "000000"}       -> 400 INVALID_OTP
rows                                                         : ["351741:1"]        <- victim's row gone
victim signs in with the correct code                         -> 400 INVALID_OTP

control, same two requests without the send-otp step:
  guess 1 -> 400 INVALID_OTP   rows: ["495393:1"]
  guess 2 -> 400 INVALID_OTP   rows: ["495393:2"]
  victim signs in with the correct code                       -> 200          <- survives
```

Measured against three rows under one identifier, a single wrong guess collapses all three to one.

The row-accumulation and delete-them-all mechanics this leans on are **already reported** by the
project's own issues — #10449 for the phone plugin ("each resend stacks a new row",
"`deleteVerificationByIdentifier` ... nukes **all rows at once**") and #10437 for email OTP — as
correctness bugs, with the fix still open in PR #10450. What those issues do not say is that the caller
chooses the identifier, so the row being destroyed can belong to a different purpose and a different
user.

#### B′. For JSON-valued purposes the check can be *passed*, not merely failed

`consumed.value.split(":")[0]` is the expected code. When the stored value is JSON, that prefix is a
constant computable from the format — it is not a secret:

```
identifier  : saml-session:okta-prod:victim@corp.test
value       : {"sessionId":"s1","sessionToken":"tok_SECRET",...}
code to send: {"sessionId"                 <- determined by the format
result      : OTP comparison SUCCEEDS; the record is consumed (deleted outright)

identifier  : saml-session-by-id:s1
value       : saml-session:okta-prod:victim@corp.test
code to send: saml-session                 <- a literal constant
result      : OTP comparison SUCCEEDS; record deleted
```

Both returned `500 FAILED_TO_UPDATE_USER` *after* the comparison succeeded, with the record gone. The
attempt budget never engages, because no attempt fails.

And even a *wrong* guess is destructive in one request, because the rejection path consumes the original
and writes back only the pre-colon fragment:

```
before : {"sessionId":"abc123","sessionToken":"xyz789","nameID":"victim@corp.test"}
after  : {"sessionId":1                       <- unparseable, unrecoverable
```

So the general statement is: **the phone-OTP check can be satisfied for any purpose whose value format is
known.** Email OTP (value `code:0`) is simply the case where the pre-colon fragment *is* the secret.

**I am not claiming token disclosure.** `verifyPhoneNumberOTP` returns nothing, and the request ends at
`FAILED_TO_UPDATE_USER`. The stored `sessionToken` is not read back to the attacker.

#### B″. The password-reset route reads one key and writes another

`/phone-number/reset-password` checks the OTP under `` `${phoneNumber}-request-password-reset` `` but
resolves the account by the raw `phoneNumber`, and on success resets that user's password
(`plugins/phone-number/routes.ts:812-868`). The two strings differ, and the caller supplies both.

`/phone-number/send-otp` writes at the **raw** string it is given, so passing
`"<victim phone>-request-password-reset"` plants a row in the password-reset key space through the
verification endpoint — and, unlike the route that is supposed to write there, it never calls
`sendPasswordResetOTP`. Measured side by side:

```
route A  POST /phone-number/send-otp {phoneNumber: "+15558887777-request-password-reset"}  x3
  rows at +15558887777-request-password-reset : ["63:0","59:0","75:0"]
  sendOTP calls                               : 3, all addressed to the identifier string
  sendPasswordResetOTP calls (victim-facing)  : 0

route B  POST /phone-number/request-password-reset {phoneNumber: "+15558887777"}            x3
  rows                                        : 3 more
  sendPasswordResetOTP calls (victim-facing)  : 3, addressed to +15558887777
```

End to end, with `otpLength` lowered to 2 so the search finishes in-process and with the OTP never read
from the test's spy: 14 plants, 41 guesses, 55 requests in the run I first recorded, then the victim's
password is the attacker's and `POST /sign-in/email` as the victim returns 200. **That count is one
draw of a randomised search, not a constant** — re-running it on 2026-10-30 took 79 plants and 237
guesses, against an expectation of 34 plants for a 100-value space at three guesses each. The negative
control — the same loop against a phone number no user holds — never succeeds.

**I am deliberately not presenting that as a practical takeover.** Two measured facts bound it:

- The guessing itself is **already reported**: issue #11162 states that "allowedAttempts doesn't
  actually stop brute-forcing, an attacker just requests a fresh OTP after each failed batch of
  guesses, which resets their attempt budget indefinitely", with the same 6-digit arithmetic. Route B
  resets the budget too, so the brute force is not created by the identifier flaw. What the identifier
  flaw contributes is **silence**: route B sends the victim an SMS on every round, route A sends them
  nothing.
- At the default `otpLength: 6` the plugin's own shipped rate limit —
  `{ pathMatcher: path.startsWith("/phone-number"), window: 60, max: 10 }`
  (`plugins/phone-number/index.ts`) — puts the expected ~667,000 requests at roughly 46 days from a
  single IP. The measurement above ran with the limiter off, which is the default outside production
  (`enabled: options.rateLimit?.enabled ?? isProduction`).

So B″ belongs in this report as a reachable *write* into another purpose's key space that suppresses the
victim's notification, not as an account-takeover claim.

#### Blast radius: the store is shared by five packages

The same `internalAdapter` store is used by **`@better-auth/sso`, `@better-auth/passkey`,
`@better-auth/oauth-provider` and `@better-auth/electron`** as well as `better-auth` itself (the
interface is `packages/core/src/types/context.ts:262-291`). Since the identifier is attacker-chosen,
every one of those key spaces is reachable; what matters is whether the key is predictable.

| Purpose | Identifier | Predictable |
|---|---|---|
| **sso — SAML session (single logout)** | `` `saml-session:${providerId}:${nameID}` `` — `sso/src/routes/saml-pipeline.ts:846`, read at `sso/src/routes/sso.ts:2367`; prefix at `sso/src/constants.ts:18` | **yes** — `nameID` is the user's SAML identifier, normally their email; `providerId` is the organisation's provider id |
| sso — domain verification | `` `_${tokenPrefix}-${providerId}` `` — `sso/src/routes/domain-verification.ts:51-57` | yes |
| sso — SAML session by id | `` `saml-session-by-id:${session.id}` `` — `saml-pipeline.ts:868` | no |
| electron | `` `electron:${generateRandomString(32,...)}` `` — `electron/src/index.ts:77,81` | no |
| passkey | `generateRandomString(32)` — `passkey/src/routes.ts:329,508` | no |
| oauth-provider | authorization code — `authorize.ts:1037` | no |

The SAML row matters most. Its value is
`JSON.stringify({sessionId, sessionToken, providerId, nameID, sessionIndex})`
(`saml-pipeline.ts:847-858`), so B′ applies directly, and **both** the session record and its by-id
companion are destroyable.

Single logout is a security control, not a convenience: when the identity provider terminates a session,
better-auth looks it up by that key (`sso/src/routes/sso.ts:2367`, where `:2366` builds the key) to revoke it. With the record gone,
the IdP-initiated logout fails and **the session outlives the revocation that was meant to end it**. The
write is already wrapped in `.catch()` and only logs (`saml-pipeline.ts:855-877`), so the failure mode is
quiet by design.

The relevant conditional is the only guard on the single `deleteSession` call in the logout handler,
and both ways of damaging the record defeat it — deletion makes `stored` falsy, truncation to
`{"sessionId"` makes `safeJsonParse` return null:

```ts
// @better-auth/sso src/routes/sso.ts:2366-2381  (handleLogoutRequest, from :2337)
const key = `${constants.SAML_SESSION_KEY_PREFIX}${providerId}:${nameID}`;
const stored = await ctx.context.internalAdapter.findVerificationValue(key);

if (stored) {
    const data = safeJsonParse<SAMLSessionRecord>(stored.value);
    if (data) {
        if (!sessionIndex || !data.sessionIndex || sessionIndex === data.sessionIndex) {
            await ctx.context.internalAdapter.deleteSession(data.sessionToken).catch(...)
```

**Not reproduced:** the SAML consequence is read from source. B and B′ were reproduced, including against
a `saml-session:`-shaped identifier, but I did not stand up `@better-auth/sso` with
`saml.enableSingleLogout` and observe a surviving session — reaching that handler requires a
`LogoutRequest` that `sp.parseLogoutRequest` accepts, which means IdP metadata and a signed document.
Please treat the SLO conclusion as analysis pending measurement; the mechanism it rests on is the one
already reproduced, and the conditional above is quoted in full so the reasoning can be checked without
rebuilding it.

### A. Authenticated: phone verification without an SMS

Proposed vector for this variant:
`CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:N/VI:H/VA:L/SC:N/SI:N/SA:N`

The attacker presents a verification value they legitimately hold. Two ways to obtain one:

**Via email OTP** — the stored value is `` `${storedOTP}:0` `` (`plugins/email-otp/routes.ts:214-215`),
and with the default `storeOTP` the OTP is stored in plaintext (`plugins/email-otp/otp-token.ts:11-33`):

```http
POST /api/auth/sign-up/email          -> 200, session cookie

POST /api/auth/email-otp/send-verification-otp
{ "email": "attacker@evil.test", "type": "sign-in" }
-> 200; the code arrives in the attacker's own inbox

POST /api/auth/phone-number/verify
Cookie: better-auth.session_token=<the attacker's own session>
Origin: http://localhost:3000
{ "phoneNumber": "sign-in-otp-attacker@evil.test", "code": "004547", "updatePhoneNumber": true }
```

Observed:

```
email spy : [{"email":"attacker@evil.test","otp":"004547","type":"sign-in"}]
status    : 200
body      : {"status":true,"token":"...","user":{...,
              "phoneNumber":"sign-in-otp-attacker@evil.test",
              "phoneNumberVerified":true,...}}
phone sendOTP spy call count: 0
```

The stored value is `004547:0`; `split(":")[0]` is `004547`; the codes match. The value format even
agrees with the phone plugin's own `${code}:${attempts}` convention, so the attempt counter parses too.

**Via SIWE** — the server returns both halves to an unauthenticated caller:

```ts
// plugins/siwe/index.ts:51,59,80-85
const SIWE_NONCE_ALPHANUMERIC_REGEX = /^[a-zA-Z0-9]+$/;
const getSiweNonceBodySchema = z.object({}).strict().optional();
...
identifier: `${SIWE_VERIFICATION_IDENTIFIER_PREFIX}${nonce}`,   // "siwe:" + nonce
value: nonce,
...
return ctx.json({ nonce });
```

`POST /api/auth/siwe/nonce` with an **empty body** yields a live record at `siwe:<nonce>` whose value is
`<nonce>`. The nonce regex forbids a colon, so `split(":")[0]` returns it intact — structurally, not by
luck. Then `{"phoneNumber":"siwe:<nonce>","code":"<nonce>","updatePhoneNumber":true}`.

On success:

```ts
// plugins/phone-number/routes.ts:537-568
await verifyAndConsumePhoneNumberOTP(ctx, opts, ctx.body);      // identifier = ctx.body.phoneNumber
if (ctx.body.updatePhoneNumber) {
    const session = await getSessionFromCtx(ctx);               // :541 — selects WHOSE row to update;
    ...                                                         //        does not re-check the body
    if (existingUser.length) { throw ...PHONE_NUMBER_EXIST; }   // :555-559 — only blocks a number already in use
    const user = await ctx.context.internalAdapter.updateUser(
        session.user.id,
        { [opts.phoneNumber]: ctx.body.phoneNumber,
          [opts.phoneNumberVerified]: true },                   // :566 — set without any SMS
    );
    await opts?.callbackOnVerification?.({ phoneNumber: ctx.body.phoneNumber, user }, ctx);
```

`phoneNumberVerified` is set and the application's `callbackOnVerification` hook fires as though a real
number had been proven. Any gate that reads that flag — trust tier, withdrawal limits, "verified users
only", anti-abuse — is bypassed.

### Reproduction notes a reviewer needs

Everything labelled reproduced or measured above was run against the **published npm package
`better-auth@1.7.14`** (registry tarball, `sha512-QxDCI0pOCCHDYmruisKhKyrvOJ6Icv9xg...`), not a local
build of the monorepo, with `memoryAdapter` and the `phoneNumber`, `emailOTP` and `siwe` plugins
enabled, driving `auth.handler(new Request(...))` directly. Node version: 22.17.0, npm 11.4.2, on
Windows-10.0.26200. The rate limiter was off, which is the default outside production
(`enabled: options.rateLimit?.enabled ?? isProduction`), so the request counts above are not
throttled numbers; the production bound is given where it matters. `phoneNumberValidator`,
`verifyOTP` and `storeOTP` were left unset except where a measurement names them.

- **An `Origin` header is required** on cookie-bearing requests; without one the response is
  `403 {"message":"Missing or null Origin","code":"MISSING_OR_NULL_ORIGIN"}`. A real attacker sends
  same-origin from their own session, so this is not a mitigation — but omitting it from a PoC makes the
  request look irreproducible.
- **`POST /siwe/nonce` takes an empty body.** Sending `{walletAddress, chainId}` yields
  `400 {"message":"[body] Unrecognized keys: ...","code":"VALIDATION_ERROR"}`.

### Preconditions

| Variant | Session | `storeOTP` | Other plugin |
|---|---|---|---|
| A — email-OTP replay | attacker's own | **must be the default (plaintext)** | `emailOTP` |
| A — SIWE replay | attacker's own | irrelevant | `siwe` |
| B — unauthenticated destruction | **none** | irrelevant | `emailOTP` |
| B′ — deterministic pass | **none** | irrelevant | any plugin storing JSON |
| C — unauthenticated account + session | **none** | irrelevant | `signUpOnVerification` set, plus any plugin whose record the attacker can mint for itself (`siwe`, `emailOTP`) |

Every row also depends on what the application's optional `verifyOTP` hook does — which is **not** the same as requiring it to be unset. See the note below the table; I had that backwards in an earlier draft.

With `storeOTP: "hashed"` or `"encrypted"`, `split(":")[0]` is a digest or ciphertext and the email-OTP
replay path closes. The SIWE route and variants B / B′ are unaffected by that setting — I measured both
under `storeOTP: "hashed"` and they still reproduce.

**The optional `verifyOTP` hook is a partial mitigation, and only for verifiers that bind the code to
the number.** I want to be exact here because my first draft of this section was wrong in the vendor's
favour, and the correction makes the finding larger rather than smaller.

When `verifyOTP` is set, `verifyAndConsumePhoneNumberOTP` (`routes.ts:330-339`) hands the pair to the
application's verifier. The store is never *read* on that path — but it is still *written*:

```ts
// routes.ts:345-357  verifyWithCustomVerifier — `identifier` is the caller's string, passed at :336
const isValid = await verifyOTP({ phoneNumber, code }, ctx);
if (!isValid) {
    throw APIError.from("BAD_REQUEST", PHONE_NUMBER_ERROR_CODES.INVALID_OTP);
}
await ctx.context.internalAdapter.deleteVerificationByIdentifier(identifier);   // :356
```

`:356` deletes whatever the caller named. No purpose check stands between the verifier's `true` and that
delete. So what closes the flaw is not the hook's presence but whether the hook refuses an
attacker-chosen `phoneNumber` — and the vendor documents the hook as an integration point for external
providers *and* for atomic single-use consumption, never saying the code must be bound to the number.

Measured against 1.7.14, two arms of one harness, same code path
(`repro/evidence/repro-3-verifyotp.txt`, `harness/h7.mjs` + `t12.mjs`):

| `verifyOTP` | B — destroy a foreign record | C — account + session | `auth.api.consumePhoneNumberOTP` |
|---|---|---|---|
| bound: `number === "+1555…" && code === "123456"` | `400 INVALID_OTP`, row survives, victim's own code still signs in | `400`, no cookie, users 0 → 0 | throws `Invalid OTP`, row survives |
| code-only: `code === "000000"` | **`200`, row destroyed by `:356`** | **`200`, session cookie set, users 1 → 2, `sendOTP` calls 0** | **returns `{status:true}`, row destroyed** |

The code-only verifier in the second row is a configuration I wrote, not one I found in the wild, and I
am not claiming it is the common case — an external provider such as Twilio Verify is handed both the
number and the code, which puts a real integration closer to the first row. What the pair establishes is
narrower and is the point: **the hook's presence is not what closes this. A hook that does not bind the
code to the number leaves B and C fully open**, and nothing in the plugin or its documentation requires
that binding.

The control for both arms is the same request with a code the verifier rejects: the row is untouched, so
the delete is gated on the verifier's verdict and on nothing else. My earlier `400` results were the
first row of that table — a bound verifier — and I had generalised them into "the store is never read,
so the flaw is out of reach". The store is not read; it is deleted. The option
is unset by default (`plugins/phone-number/types.ts:38` declares it `verifyOTP?:`) and is documented as
an integration point for external verification providers such as Twilio Verify, and for atomic
single-use consumption under parallel redemption — not as a security requirement
(`docs/content/docs/plugins/phone-number.mdx:131-133,346-350`). The plugin's documentation does not
mention verification identifiers, storage keys, purpose isolation or prefixes anywhere.

**A third consumer reaches the same delete, and it is not an HTTP route.**
`verifyAndConsumePhoneNumberOTP` has exactly two call sites — `routes.ts:375` and `:538` (the function
itself is defined at `:321`). `:538` is `POST /phone-number/verify`. `:375` is `consumePhoneNumberOTP`,
and it differs in two ways that matter in opposite directions: it has **no session check and no
`updatePhoneNumber` branch at all**, so the sentence above about `getSessionFromCtx` is a fact about the
verify route only — but it is also registered **without a path** (`createAuthEndpoint` is called with the
options object as its first argument, `metadata: HIDE_METADATA`, and the doc comment at `:359-366` labels
it `auth.api.consumePhoneNumberOTP`). Measured: `auth.api.consumePhoneNumberOTP.path` is `undefined`
while every sibling has a string, and four plausible paths all return `404`. **So it is not remotely
reachable, and I am not claiming it as an attack surface.** It matters for the fix: an application that
calls `auth.api.consumePhoneNumberOTP` with a value derived from user input hands `:356` an arbitrary
identifier, which is the last row of the table above.

**`verification.storeIdentifier: "hashed"` is not a mitigation.** The attacker's raw identifier is hashed
the same way before lookup, so the result is identical. (Noting this because the 1.7.7 advisory discusses
that option.)

### What this report does not claim

Measured and negative, so the claim above is bounded rather than open-ended:

- **No takeover of an existing account from the identifier flaw alone.** The verify path hands out a
  session for whichever user has `phoneNumber` equal to the caller's string, which I confirmed by
  planting a record at a user's phone number and receiving that user's session with no password. But
  the pairs of (identifier, value-the-attacker-knows) actually obtainable are
  `` `${type}-otp-${email}` `` for any address the attacker controls, `` `siwe:${nonce}` ``,
  `` `reset-password:${token}` `` for the attacker's own token, and the attacker's own phone number —
  none of which can equal a victim's stored phone number. The planting step is therefore not reachable
  for a bare phone number, and I am not claiming it is.
- **Cross-purpose *writes* are rejected by the other consumers I tested.** A `${code}:0` row planted at
  `` `reset-password:<token>` ``, `` `delete-account-<token>` `` and `` `one-time-token:<token>` `` is
  refused by `/reset-password` (`USER_NOT_FOUND`), `/delete-user/callback` (404) and
  `/one-time-token/verify` ("Session not found"), because each reads the value as an id. The email-OTP
  key space is the exception, since it uses the same `code:attempts` format.
- **No token disclosure**, as above.
- A duplicate account on an existing email, via a `getTempEmail` collision, did appear under
  `memoryAdapter` — but `memoryAdapter` declares no unique constraint, so that is an artifact of the
  test adapter and I am not reporting it.

### Affected versions

`<= 1.7.14` on the stable line (current latest), which is what the affected-versions field of this
advisory states.

The prerelease line is also unfixed, and I am noting it separately because semver puts
`1.8.0-beta.3` **above** `<= 1.7.14`, so that range does not cover it: its `dist` still contains
`identifier: ctx.body.phoneNumber` and `identifier: phoneNumber`, and the string `phone-number:` appears
zero times. The prerelease is not just equivalent to the released file; it is the same file: on 2026-10-30 the
blob sha of `packages/better-auth/src/plugins/phone-number/routes.ts` is `94de142b` at `v1.7.14`, at
`v1.8.0-beta.3` and at `main` (tip `a7b085f`, 2026-10-29) alike. Widen the range to include the 1.8 prereleases if
you track them as affected; I have left the field at the stable line rather than guess your policy.

### Suggested fix

1. Namespace the identifier as every other purpose does — `` `phone-otp:${phoneNumber}` `` at
   `routes.ts:132`, `:291`, `:739`, and correspondingly in `verifyPhoneNumberOTP` (`:904`) and
   `matchesUsableStoredPhoneNumberOTP` (`:964`). **Include the delete at `:356`**, inside
   `verifyWithCustomVerifier`: it is the one store operation that is reached even when the application
   supplies its own verifier, so leaving it unnamespaced leaves the destruction variant open to any
   verifier that does not bind the code to the number. Namespacing the three reads and three writes but
   not that delete would be the kind of partial fix this report is about.
2. Defence in depth, matching magic-link: store
   `JSON.stringify({ type: "phone-otp", code, attempts })` and require that shape on read, so a foreign
   record cannot satisfy the comparison even if a custom identifier hasher collapses the key spaces.
3. Stop deriving the expected code with `value.split(":")[0]`. Parse a declared structure instead; the
   current split is what makes a JSON-valued record's "code" predictable.
4. Call `phoneNumberValidator` on the verify path too, not only on send.

Item 1 alone closes the cross-purpose reach. Items 2 and 3 are what make the fix robust to the same
class reappearing in another plugin.

### The complete fix is an open pull request, and has been since March

I want to be precise about this rather than rhetorical, because the obvious overstatement — "the
vendor refused to namespace the phone plugin" — is false and one click from refutation. No maintainer
has said anything either way. What the record shows is a three-PR chain in which the general fix was
written, triaged *toward*, and never landed.

| | |
|---|---|
| **#7600** | 2026-01-25, `xiaoyu2er` — magic-link prefix only. Reviewed `APPROVED` by `himself65` ("LGTM, please sign CLA"), labelled `ready`. Closed 2026-05-19 by `gustavovalverde`: "Closing in favor of #8326." — "this PR's magic-link-only inline prefix is a strict subset". |
| **#8318** | 2026-03-03 04:59, `himself65` — inline prefixes for every unprefixed plugin, naming `phone-number:${phoneNumber}` and `phone-number:${phoneNumber}:request-password-reset`. **Closed by its own author** at 07:33 the same day, 2h33m later: "Closing, will do this in another PR". The only two reviews on it are bots (`cubic-dev-ai[bot]`, `copilot-pull-request-reviewer[bot]`). |
| **#8326** | 2026-03-03 09:25, `himself65` — **that other PR, and it is still open.** "feat(core): add namespace parameter to verification adapter methods", 33 files, +885/-524. Its diff adds 13 namespace literals (8 × `"phone-number"`, 5 × `"phone-number-password-reset"`) across 11 hunks, **all of them in `packages/better-auth/src/plugins/phone-number/routes.ts`** — details below. |
| **1.7.7** | 2026-09-30 — CVE-2026-114607 (critical, 9.1) forces the change for two purposes. PR #11494 adds `magic-link:` and `auth-state:` inline, by hand. #8326, which covers every purpose including this one, stays open. |

Every person in that table is `CONTRIBUTOR` — `himself65` (author of #8318 and #8326, and the
approver on #7600), `xiaoyu2er` (author of #7600) and `gustavovalverde` (who closed it). There is
no `MEMBER` or `OWNER` statement anywhere in the three threads, so I am not claiming a maintainer
decision in either direction, and the close on #8318 was its own author's. The verifiable statement is narrower and stronger: **the namespace this report
asks for has existed as written code in an open pull request since 2026-03-03, and the purpose
isolation that a critical CVE forced in September was applied to two keys by hand while that PR sat.**

Measured in the published `1.7.14` package, the asymmetry is inside a single PR's scope — #8318
proposed four namespaces and exactly one of them is present today, the one the CVE forced:

```
prefix occurrences in better-auth@1.7.14 dist        files  occ
  phone-number:                                          0    0   <- #8318 proposed
  phone-number-password-reset                            0    0   <- #8326 proposed
  oidc-code:                                             0    0   <- #8318 proposed
  mcp-code:                                              0    0   <- #8318 proposed
  magic-link:                                            1    1   <- #8318 proposed; landed via #11494
  auth-state:                                            1    1   <- landed via #11494
  reset-password:  1/3   delete-account-  1/2                     <- already prefixed, and the
  one-time-token:  1/2   2fa-otp-         1/3                        positive control that this
  trust-device-    2/2   siwe:            2/3                        grep fires at all
```

And #8326's own mechanism is absent: the four adapter methods in 1.7.14 take no namespace —
`createVerificationValue: async (data)`, `findVerificationValue: async (identifier)`,
`deleteVerificationByIdentifier: async (identifier)`,
`updateVerificationByIdentifier: async (identifier, data)`. The word `namespace` appears 9 times in
the whole `dist`, all of them unrelated (`pg_namespace` in migration SQL, and plugin error-code
namespaces in `anonymous`, `microsoft-entra-id`, `siwe`), against 162 occurrences of `identifier` as
the control.

I raise this for one reason: the natural first read of this report is "the phone plugin was missed in
the 1.7.7 sweep". The record says something narrower and more actionable — the general fix is written
and open, and the phone-number plugin is the part of it that a security fix has not yet reached.

The #8326 row above is the one worth opening, because the change is in the plugin file this report is
about, not in a document. Three things in that diff, each a line a reviewer can check:

Verbatim from `gh pr diff 8326`, four hunks of the eleven, unedited except for the `…` lines that
mark where I cut surrounding context (`repro/evidence/pr8326.diff` has the whole thing):

```diff
# sendPhoneNumberOTP — this is the write this report abuses
@@ -275,11 +278,14 @@ export const sendPhoneNumberOTP = (opts: RequiredPhoneNumberOptions) =>
 			}
 
 			const code = generateOTP(opts.otpLength);
-			await ctx.context.internalAdapter.createVerificationValue({
-				value: `${code}:0`,
-				identifier: ctx.body.phoneNumber,
-				expiresAt: getDate(opts.expiresIn, "sec"),
-			});
+			await ctx.context.internalAdapter.createVerificationValue(
+				{
+					value: `${code}:0`,
+					identifier: ctx.body.phoneNumber,
+					expiresAt: getDate(opts.expiresIn, "sec"),
+				},
+				"phone-number",
+			);
…
# verifyPhoneNumber — the namespace goes into BOTH branches, the custom-verifier one included
@@ -471,16 +477,19 @@ export const verifyPhoneNumber = (opts: RequiredPhoneNumberOptions) =>
 				// Clean up verification value
 				const otp = await ctx.context.internalAdapter.findVerificationValue(
 					ctx.body.phoneNumber,
+					"phone-number",
 				);
 				if (otp) {
 					await ctx.context.internalAdapter.deleteVerificationByIdentifier(
 						ctx.body.phoneNumber,
+						"phone-number",
 					);
 				}
 			} else {
 				// Default internal verification logic
 				const otp = await ctx.context.internalAdapter.findVerificationValue(
 					ctx.body.phoneNumber,
+					"phone-number",
 				);
 
 				if (!otp || otp.expiresAt < new Date()) {
…
# requestPasswordResetPhoneNumber — the suffix stops being part of the identifier
@@ -705,11 +717,14 @@ export const requestPasswordResetPhoneNumber = (
 				],
 			});
 			const code = generateOTP(opts.otpLength);
-			await ctx.context.internalAdapter.createVerificationValue({
-				value: `${code}:0`,
-				identifier: `${ctx.body.phoneNumber}-request-password-reset`,
-				expiresAt: getDate(opts.expiresIn, "sec"),
-			});
+			await ctx.context.internalAdapter.createVerificationValue(
+				{
+					value: `${code}:0`,
+					identifier: ctx.body.phoneNumber,
+					expiresAt: getDate(opts.expiresIn, "sec"),
+				},
+				"phone-number-password-reset",
+			);
…
# resetPasswordPhoneNumber — and the read is changed to match
@@ -782,7 +797,8 @@ export const resetPasswordPhoneNumber = (opts: RequiredPhoneNumberOptions) =>
 		async (ctx) => {
 			const verification =
 				await ctx.context.internalAdapter.findVerificationValue(
-					`${ctx.body.phoneNumber}-request-password-reset`,
+					ctx.body.phoneNumber,
+					"phone-number-password-reset",
 				);
```


That covers more of this report than the summary above suggests:

- the first hunk is the exact `createVerificationValue` call that lets a caller write under any key;
- the second adds the namespace in the `opts.verifyOTP` branch too — in March that branch still did
  its own `findVerificationValue` and `deleteVerificationByIdentifier` inline, which in `1.7.14` is the
  refactored `verifyWithCustomVerifier` and its `:356` delete. That is the hunk that covers the
  custom-verifier case this report measures above;
- the third deletes the string concatenation that makes B″ possible — once the suffix is a namespace
  argument rather than part of the identifier, `send-otp` can no longer address the password-reset
  key space at all.

One honest caveat: the diff is against the tree as of March. Its hunk headers sit at `:119`, `:275`
and `:471` where the same calls are at `:131`, `:291` and `:484` in `v1.7.14`, and the attempt
parsing it patches has since been refactored into `parseVerificationAttempts`, so it would need a
rebase. It carries one commit, `0cb01490`, authored `2026-03-03T09:24:55Z` — 19 seconds before the PR was
opened — and nothing since: 240 days as of 2026-10-30. Its only later timestamp is an `updated_at` of
`2026-05-19T11:03:34Z`, five seconds after #7600 was closed in its favour at `11:03:29Z`, which is
the cross-reference, not work on it. A stale branch is a reason it has not landed; it is not a
reason the namespace is wrong.

### Relationship to CVE-2026-114607

This is an **incomplete rollout of PR #11494**, not a new discovery of the bug class. That advisory
(CVSS **v3.1** 9.1, `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`, affected `>= 1.4.0-beta.18, < 1.7.7`, patched
1.7.7) named Magic Link, Generic OAuth, OAuth Proxy, social providers and SAML, and added exactly two
prefixes. It does not mention the phone-number plugin, does not mention `phoneNumber` being used as an
identifier, and does not state that other plugins remain unprefixed. Its own upgrade note — "Custom identifier
hashers must preserve the purpose prefix in the value they hash." — is evidence that the prefix is
treated as the security boundary, which is the boundary the phone-number plugin never had.

### Relationship to the open issues

Eleven issues and pull requests, in nine rows below, touch parts of this. None of them reports the
vulnerability; one of them (#8318, above) proposes the fix without it. I list them so the overlap is
visible rather than discovered later. The count is the table's own — 11 distinct numbers across 9 rows,
re-counted from this file rather than carried over from an earlier draft, where it read "Seven".

| Issue | What it reports | What it does not say |
|---|---|---|
| **#8318** (closed by its author) / **#8326** (**open**) | #8318 names this report's fix including the phone-number prefix; #8326 is the successor it points to and carries a `phone-number` namespace row | both are framed as housekeeping — no exploit, no security framing — and both predate CVE-2026-114607; neither records a maintainer decision |
| **#11747** (open) | asks for the purpose to be passed to `verifyOTP` | states the opposite premise — "that identifier is how the built-in path enforces purpose" |
| **#11023** (open) | email-verification OTP "is keyed by address, not by user: pre-registration allows account takeover" — the same class, and it proposes to "scope the verification identifier by userId" | it is about occupying an address in the email-OTP flow; it does not say a caller can name an arbitrary key |
| **#10449** (open) | phone OTP rows accumulate on resend; `deleteVerificationByIdentifier` "nukes **all rows at once**" | treats both as correctness bugs for one number; no attacker-chosen identifier, no other purpose |
| **#10437** (open) | the same accumulation for email OTP, and that the schema never declares `identifier` unique | same |
| **#11162** (open) | "allowedAttempts doesn't actually stop brute-forcing" because a fresh send resets the budget | a rate-limiting feature request; nothing about which key is being guessed |
| **#11972** (open) | the email-OTP reset endpoint will "accept any string as `email` and store a `verification` row for it before checking anything" — the closest existing report of *any string becomes an identifier* | it is about a malformed address being written (size, validation), on a plugin whose identifier **is** namespaced (`${type}-otp-${email}`), so an attacker-chosen email still cannot reach another purpose's key space |
| **#12091** / PR #10443 | a resend-versus-wrong-guess race inside `consumeVerificationValue` on the email-OTP path | needs concurrency and stays within one purpose |
| **PR #11971** (open) | removes four `deleteVerificationByIdentifier` calls on the email-OTP send routes, because deleting the row makes every wrong code answer `INVALID_OTP` for an unknown address while a registered one reaches `TOO_MANY_ATTEMPTS` on the 4th | it is an account-existence oracle in the *absence* of a row, inside the namespaced email-OTP key space; it does not say the caller chooses the key, and keeping a row does not stop a delete aimed at a different purpose |

Issue #11747 is worth quoting in full, because it is the clearest statement that the prefix is understood
to be the boundary: "The built-in check already scopes reset codes through the
`${phoneNumber}-request-password-reset` identifier. Coordinate this change with any planned rework of
phone OTP storage, since that identifier is how the built-in path enforces purpose." On the verify path
the identifier is the caller's raw string, and nothing checks the purpose of the record found under it.

Also relevant to the preconditions: #10697 reported that `/phone-number/reset-password` ignored a custom
`verifyOTP`. That was fixed in `f0ce580f` (2026-10-14, "use custom verifyOTP when resetting the
password", #10698), which is why in 1.7.14 `verifyOTP` closes the reset route as well as the verify
route. PR #10917 (hashed/encrypted phone OTP storage), PR #11960 (`storeOTP` for phone-number) and
PR #11753 (purpose passed to `verifyOTP`) are all still open, and none of them adds a namespace prefix.

I checked all 37 published better-auth advisories (re-pulled 2026-10-30, the same 37 `ghsa_id`s as
the day before, `state: published` on 37/37; `phone` matches 0 of them and `sms` 0, while `session`
matches 19 and `verification` 23 with the same reader, which is why the zero is a measurement). Two use cross-purpose language and I want to be
exact about them rather than claim a clean zero. `GHSA-965c-763c-88jm` is the 1.7.7 fix discussed
above. `GHSA-r4xp-prcw-77qf` (OAuth Proxy, high) warns in its *Workarounds* section that switching
`account.storeStateStrategy` "can expose a separate cross-purpose verification-record path in
affected releases", and says to "Ensure the two flows resolve to distinct stored identifiers" — but
that is the same OAuth-state-versus-Magic-Link pair, for the same affected range (`< 1.7.7`), and the
word `phone` appears **0 times** in its description (measured). No advisory concerns the phone-number
plugin, the identifier it uses, or a purpose whose key space has no prefix at all.