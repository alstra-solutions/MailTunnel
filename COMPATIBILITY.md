# Maileroo and email standards coverage

The table uses the operation numbers of the account reference. It describes route coverage, not interchangeable provider behavior. Fifty-two operations have handlers with the limitations below. Two hosted provisioning operations return HTTP 501. Account Bearer keys grant full instance access. Never give one to a sending client or an untrusted receiver.

| Account reference | Supported behavior and exceptions |
|---|---|
| 02–04 | Single administrator metadata and local recipient counts. Summary includes available country information. Timeline groups by UTC creation day for up to 365 populated days with no daily geographic breakdown. No billing, plans or provider telemetry. |
| 05–08 | Log search supports reference, message identifier, sender, recipient, exact subject, time, state and tags. Use the reference for detail, five-minute sandboxed preview and explicit resend. MIME is reconstructed. Resend requires delivered DSN state for every recipient and an added sender domain. It checks MX, limits and suppressions again. One new message per source and at most 1,000 resends per rolling day. No retry of uncertain or failed mail through this route. |
| 09–13 | Custom domains, DNS scans and deletion safeguards. Hosted free domains are unavailable. An added domain with a published DKIM record is required to submit, and passing authentication DNS to send. Identities are optional. |
| 14–17 | Interaction tracking and UTC hourly/monthly recipient admission limits, serialized per domain across API and SMTP. Scheduled messages count on admission. Set a limit to null to remove it. Local totals and domain log summaries only. No custom tracking hostname. |
| 18–23 | Inbound rule CRUD, priority, stop, exact recipient or header matching, catch-all and HTTPS callback test. No general inbound mailbox on port 25, email forwarding, regex, custom expressions, spam screening or authentication evaluation. The callback test returns status and omits response content. |
| 24–32 | Domain SMTP and sending key lifecycle including rotation. Passwords and API keys are returned on issuance. Account keys are separate. |
| 33–35 | Global suppression list, create, delete by numeric ID or email. Permanent recipient failures are handled separately from policy failures. |
| 36–41 | HTML and blank editor templates, name, subject and source edits. The edit URL grants access to one template for one hour or until restart or account key deletion. Protect it like a password. No ZIP import, URL fetch or visual editor. |
| 42–48 | Application CRUD, secret rotation and delivery state counts. Explicit sender domains are required. IP restrictions evaluate the immediate peer. |
| 49–52 | HTTPS webhook CRUD, HMAC signature, recipient state events, five delivery attempts. Only direct public IPv4 targets on HTTPS port 443. Event payloads and names differ from hosted analytics. |
| 53–55 | Lists verified owner-operated exits. Claim and release return 501. Pair and manage hosts in Exit Nodes. |

Provider scopes, filter fields, pagination, response bodies and error details vary. Unsupported fields may be ignored. Check client behavior before migration.

## Submission

Email API operations 02–06 cover JSON basic, template, bulk, scheduled listing and cancellation under /api/v2/emails. Use a sending key. Limits are 500 messages per atomic bulk request, 100 distinct recipients per message, 26 MB request and 24 MB normalized message. Attachments use base64. Templates use a subset of Handlebars helpers. Dates, tracking, tag and webhook formats have local conventions. SDK, WordPress plugin and provider-hosted feature equivalence is unverified.

Disposable domain policy applies to all submission credentials. A blocked recipient rejects an API batch with HTTP 422, success false, a named recipient in message and null data. SMTP rejects each matching envelope recipient with 550 5.7.1 before DATA. Other recipients can proceed. Check Activity for disposable_domain events.

SMTP relay operations 01–03 cover implicit TLS and STARTTLS with PLAIN or LOGIN after encryption. A 24-hex X-Maileroo-Ref-ID, X-Tag-* and X-Maileroo-Track yes/no are recognized. MIME is reconstructed with a new Message-ID. Envelope recipients control delivery. The From address must be on an added domain with a published DKIM record. Valid custom headers pass through unchanged. API headers accept any valid name up to 128 characters and values up to 768, with template variables. Refusals state the reason with a 5xx code. Controller faults return 4xx. Mail is queued during recipient DNS outages. List-Unsubscribe and List-Unsubscribe-Post survive submission and DKIM signing. The sender application must supply the correct HTTPS unsubscribe endpoint, process requests, manage consent and remove unsubscribed recipients.

## Optional trusted inbound adapter

Native DSN handling is independent of this inbound adapter. Keep INBOUND_SIGNING_KEY unset to disable general ingestion. A trusted server that already controls an account key may POST JSON to /v1/domains/:domainId/inbound after filtering and authenticating mail upstream. Supply event_id with 12–96 alphanumeric, underscore or hyphen characters, recipient and raw_email as a UTF-8 string up to 2 MB. Configure a random signing key of at least 32 characters and verify the hexadecimal HMAC-SHA256 in x-maileroo-signature over the exact callback bytes. Up to ten distinct callbacks run once per event. Duplicates return 409. Inspect the accepted and failed counts. This adapter has no automatic callback replay. Keep access restricted to trusted infrastructure.

## Standards and delivery

- RFC 5321, 5322, 6409, 3207, 4954, 8314 and 8997 inform submission. TLS 1.2 minimum, SIZE, PIPELINING and 8BITMIME are available. ASCII mailbox syntax is restricted. No SMTPUTF8, internationalized DSNs, group From, CHUNKING, BINARYMIME, LIMITS, RRVS, REQUIRETLS propagation or DSN extension negotiation. Unadvertised extension parameters are unsupported.
- RFC 6376, 7208, 7505 and 9989 inform DKIM signing, SPF preview, null MX rejection and authentication checks. DNS failures hold or reject mail. Explicit MX records are required even where RFC 5321 permits implicit address fallback. DNS checks do not replace a receiving-side DMARC evaluator. No aggregate or forensic report generation.
- The exit requires verified STARTTLS, enforces discovered MTA-STS policies and checks supported authenticated TLSA leaf associations. It does not implement independent DNSSEC validation, trust-anchor DANE or TLS-RPT. See the exit repository for the trust model and policy cache lifetime.
- RFC 2034, 3463, 5248, 6647 and 7504 inform response handling. Explicit safe temporary outcomes can retry after 30, 60, 120 and then 180 minutes by default. The 43rd unsuccessful deferred attempt expires. Enhanced 4.7 policy responses stop. Permanent errors stop. Ambiguous outcomes remain unknown. No immediate fallback after DATA. Waiting for identity, DNS or enabled infrastructure does not consume attempts and can be indefinite.
- RFC 3464, 5965 and 6522 inform token-correlated mailbox processing. A positive MX reply records acceptance only. Supported DSNs can report delay, failure or delivery. Eligible immediate 5.1.1 failures and authenticated 5.1.1 DSNs suppress the recipient. Unverified reports remain available for review only. Abuse reports require correlation. No MDN, non-abuse feedback workflow, automated postmaster service, provider complaint enrollment or automatic responses. Open and click signals can be generated by proxies. Human reading and inbox placement cannot be inferred.

Run the test commands in README.md. Queue and SMTP tests need the isolated database and TLS listeners. The additional fixtures use a signed exit, STARTTLS sink, test mailbox and local HTTPS hooks. They exercise selected behavior and do not certify complete RFC or provider conformance.
