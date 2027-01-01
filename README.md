# MailTunnel

Single-administrator submission service with a PostgreSQL queue, user-verifying passkeys, a React/shadcn console and separate [stateless exits](https://github.com/alstra-solutions/MailTunnel-Exit). The controller never connects directly to recipient SMTP servers.

## Deployment

Use Docker Compose or an EasyPanel Git Compose service on main. Route HTTPS to app port 3000. Publish implicit TLS on 465 and 2465 to container 2465, STARTTLS on 587 and 2525 to 2587. Keep PostgreSQL private. Allow TCP 853 to the encrypted resolvers and outbound HTTPS. Use private environment variables.

- ORIGIN is the canonical HTTPS URL. SMTP_HOST is a DNS-only hostname. PUBLIC_IP is the service IPv4.
- SMTP_PEM is base64 of a concatenated private key and full certificate chain for initial startup. To automate renewal set SMTP_ACME=true after accepting the Let's Encrypt subscriber agreement. Route TCP 443 with an exact HostSNI rule for SMTP_HOST in TLS passthrough mode to the implicit TLS listener. Do not terminate TLS at the proxy. This also allows implicit TLS clients with SNI to connect on 443. The service handles tls-alpn-01 challenges, stores the account and certificate in PostgreSQL, checks twice daily and reloads both listeners when issuing or renewing within 30 days of expiry. Monitor /health and certificate expiry. Keep the bootstrap certificate protected.
- POSTGRES_PASSWORD is random hexadecimal. Encrypt and restrict database volumes, backups and environment configuration. Message content, credentials for external mailboxes, signing keys, attachments and activity are retained centrally.
- ENROLL_HASH is the lowercase SHA-256 hex digest of a random 32-byte enrollment token represented as hex, hashed without a newline. Keep the original token offline. Register a user-verifying passkey over HTTPS. Only one registration can win the database insert. Sessions expire after eight hours or a restart.
- UPDATE_HOOK optionally points to an HTTPS POST webhook scoped to redeploy this Git checkout. No Docker socket is needed. TRUSTED_PROXY optionally identifies one immediate proxy address which must strip spoofed Cloudflare headers and accept only Cloudflare traffic. Leave unset otherwise.

Start with docker compose up -d --build. Register sender domains. Set up the native receiver before enabling delivery or select legacy mailbox mode. External SMTP settings verify credentials only. For Listmonk select TLS and PLAIN, the generated credential, a From address on an added domain and an accessible implicit TLS port. Maintain consent and unsubscribe handling in the sending application.

## Pairing and DNS

Use the public Ed25519 SPKI from Exit Nodes or /.well-known/mailtunnel-controller.pub over authenticated HTTPS. Pin this key on each exit. Add the DNS-only hostname and public IPv4 in Exit Nodes. New and unverified legacy entries cannot deliver. Verify sends a signed challenge probe without email. Authorize SPF checks A, PTR, HELO SPF and the signature while keeping a new exit paused. DNS Health then previews records. Enable only after reviewing the queue. Pause stops new dispatches and preserves the SPF authorization. Revoke SPF also pauses the exit. In-flight transactions may complete.

The default envelope domain is bounce under each sender domain. In mailbox mode it is the mailbox domain when configured, otherwise each sender domain. Keep one SPF TXT record at each envelope domain. Both options retain existing senders and the terminal qualifier.

- Direct flattening expands positive IP and include terms into a snapshot, with zero DNS lookups when fully expanded. Refresh snapshots after upstream changes. Existing a, mx and exists terms remain dynamic and are explicitly identified.
- A stable include of _spf followed by the service domain consumes one additional lookup. Publish the shared record before including it. Existing includes remain intact. The preview refuses a new include over ten lookup terms and rejects cycles, conflicting qualifiers, unsupported policies, duplicate SPF records and unsafe rewrites. Review complex mechanisms, void lookups and DNS packet sizes separately.
- Optional automation requires CF_SPF_ZONE_ID, CF_SPF_TOKEN with DNS edit limited to the service zone, and CF_SPF_WRITE=true. Enable publishing in SPF Flattening. The worker reconciles only the shared TXT record every five minutes. It refuses existing unmarked policies, CNAMEs, duplicates and content over 255 bytes. Never supply a global key. The application never edits envelope domains. A paused but explicitly SPF-authorized exit remains in the preview until revoked. With no authorized exits, automatic publication stops and the panel gives instructions instead of a replacement record. Review stale DNS grants manually after the final revocation. Dynamic address and MX mechanisms in provider includes consume lookup budget and remain in their original include. The preview does not resolve them into static IP snapshots.

## GitHub updates

Use a deployment webhook unique to this Git Compose service, pinned to the intended repository and main branch. Store its HTTPS URL in UPDATE_HOOK. Sign in with the administrator passkey and confirm Deploy latest main in Settings. For a remote node install the [dedicated socket updater](https://github.com/alstra-solutions/MailTunnel-Exit#signed-updates-on-a-dedicated-linux-host), pause the node, verify it and use Check updater before confirming Update. The controller refuses requests during an observed delivery and rate-limits update attempts for one minute per process. Pause every active exit and drain in-flight attempts before updating the controller. The check cannot prevent new work starting on an enabled exit during a rebuild. Accepted means a deployment request reached the hook. Verify the Git revision and health before enabling delivery.

## Compatibility

| Surface | Supported operations |
|---|---|
| POST /api/v2/emails | X-Api-Key and Bearer, address objects, To/Cc/Bcc, reply_to, subject, plain/html, selected X and List headers, tags, base64 attachments, tracking, reference_id, scheduled_at |
| /bulk and /template | Atomic bulk up to 500 within size limits, numeric templates, Handlebars variables, conditions, iteration, comparisons and formatting, ISO and English natural-language dates |
| /scheduled | Credential-scoped list and cancellation by reference |
| SMTP | Implicit TLS and mandatory TLS before AUTH, PLAIN and LOGIN, MIME reconstruction, envelope recipients, X-Maileroo-Ref-ID and X-Maileroo-Track |
| Account /v1 | Separate privileged Bearer keys. Account metadata, summary, timeline, filtered logs, reconstructed MIME, sandboxed preview, custom domains, analytics, tracking settings, DNS scans, scoped SMTP accounts and sending keys, suppression management, HTML templates, applications and webhook CRUD |
| Webhooks | HTTPS only, direct public A records, HMAC-SHA256 hex x-maileroo-signature, PostgreSQL outbox and five tries. accepted denotes queued, mx_accepted denotes recipient MX responsibility. Consumers should deduplicate by event_id. |

See the [compatibility matrix](COMPATIBILITY.md) for individual exceptions. Partial support includes trusted upstream inbound callbacks, HTML source edit sessions and guarded manual resend. Hosted inbound mailboxes, visual drag-and-drop editing, ZIP/URL import, dedicated-IP ordering and free domains are unavailable. Date helpers, filters, limits, pagination, error schemas, application restrictions and scopes differ. Console credentials are instance-wide. Domain credentials still require authorized identities. Application sender domains are deny-by-default. IP filters see the immediate socket peer. Maximum 100 recipients per message, 26 MB JSON, 24 MB normalized content or SMTP, restricted ASCII addresses. SMTP reconstruction may change MIME and inline IDs.

MX acceptance does not confirm inbox placement. Tracking is optional and susceptible to proxy activity. Eligible immediate recipient failures and authenticated correlated failed DSNs with 5.1.1 suppress the address. IMAP scans unread reports below 2 MB. Token-correlated delayed, delivered and failed DSNs and ARF abuse reports update the matching recipient only. Native uncorrelated reports require manual review. Aggregate reports are unsupported. Temporary delivery retries are scheduled at 5, 12, 20, and 45 minutes, then at 2 and 4 hours and every 4 hours thereafter. `ROUTING_MAX_AGE_HOURS` defaults to 48, with `RETRY_ATTEMPTS` as an additional attempt cap. Greylisting, rate limits and ambiguous post-DATA results pin retries to the original exit. A serial worker limits throughput. Mail routing uses encrypted DNS only with no implicit A fallback. Operational controls such as Docker discovery and deployment hooks use platform networking. No full RFC conformance is claimed.

Routing groups recipients by MX infrastructure and shows scoped cooldowns, exit weights, and overrides. Activity preserves SMTP responses and route decisions. Settings supports automatic exit ASN lookup with an optional network override, plus a TLS-verified fallback SMTP relay. The dashboard holds a sending credential after blocks on three exits in 24 hours and lets an administrator resume it. Webhooks can opt in to `routing_customer_paused`.

## Blocklists

MailTunnel checks each exit address in Spamhaus ZEN every hour, before delivery is enabled, before an exit's first delivery after an upgrade or address change, and after a recipient refuses the address or its network. Exit Nodes and DNS Health show the list, reference, last check time and who can request removal.

- SBL, CSS, XBL, DROP and BCL count as listed. The exit is skipped for every recipient until a later check shows it is not listed. SMTP submission and bounce intake through it continue.
- PBL is a policy list. It is shown but does not stop delivery.
- Spamhaus error codes (127.255.255.x), timeouts and unexpected answers show as Unknown, never as listed or clear. After a failed check, an exit last confirmed as listed stays skipped and other exits keep delivering. Failed checks are repeated after ten minutes. Each check first confirms that the list returns its documented test entry.
- If every enabled exit is listed, mail waits on the normal retry schedule, or uses the fallback relay if one is set. The dashboard shows an alert. Webhooks can opt in to `exit_blocklisted` and `delivery_held_blocklist`.
- Deliver anyway on an exit overrides the skip for the current listing. It ends when that listing clears.

Spamhaus refuses queries through public resolvers. The controller finds the zone's name servers over its encrypted resolvers, then asks those servers directly, so allow outbound UDP and TCP 53. Names and results in these queries are not encrypted. Spamhaus allows this free of charge for small, non-commercial use from an identifiable network. See its [fair use policy](https://www.spamhaus.org/organization/dnsblusage/). For other use, or if checks stay Unknown, save a Data Query Service key under Settings. It is stored in the controller database and never shown again. Other blocklists are recognized only from a recipient's refusal text, which starts a temporary cooldown.

Activity records the mail server name and address for each attempt when the exit reports them. Older exits omit them.

Run `TEST_BLOCKLIST=1 node --test tests/blocklist.test.js` with DATABASE_URL pointing to an empty loopback PostgreSQL database named blocklistfixture.

## Tests

Use Node 24+, npm ci, npm run build and npm test. For integration use only a disposable PostgreSQL database with no exits, a local service with the same ORIGIN and DATABASE_URL as the tests and a disposable certificate. TEST_QUEUE=1 enables API, TLS, STARTTLS, suppression and scope tests. TEST_SMTP_PORT and TEST_STARTTLS_PORT default to 2466 and 2587. Public MX lookups occur. Never connect this fixture to a production exit.

For the additional fixtures clone the exit repo alongside this checkout. Use an isolated database named queuefixture with no other delivery worker running. Submit a local Listmonk message with SMTP username listmonk first. Set TEST_FIXTURE_PEM to a disposable combined PEM valid for exit.example.org and loopback, SMTP_HOST to exit.example.org and NODE_EXTRA_CA_CERTS to the fixture certificate. TEST_MAIL_PASSWORD enables GreenMail with postmaster@example.org on local ports 13465 and 13993. The tests use a signed HTTPS exit and a controlled STARTTLS sink, mock update hooks, ALPN challenge, event signature and IMAP report replay. Destroy the disposable database after testing.

### Pairing an existing exit

Open Exit Nodes after signing in. Use the fragment `#pair=HOSTNAME,IPV4` on the console URL. Substitute your own DNS-only hostname and public IPv4. The fragment only fills the review form. Confirm Add and then select Verify. The exit already trusts the controller public key. HTTPS authenticates the exit. No separate exit key is entered. Verification leaves delivery and SPF authorization unchanged.

Deployment operators can instead set PROVISION_PAUSED_EXIT for one deployment to a fresh 32-character lowercase hexadecimal operation ID, a slash, then the hostname and IPv4 separated by a comma. Use an existing registered controller and an installed exit only. The startup operation checks the A record and runs a signed probe. A successful transaction records a private audit entry in config and a verified paused exit with SPF authorization off. Container readiness independently reads both records while this setting is present. Check readiness and then remove the setting and redeploy. Reusing the same ID cannot recreate a deleted entry or change its address. A conflicting entry, active node or existing SPF grant is refused.

For an explicit SPF-only grant on an already verified paused node, append `/spf/SENDER_DOMAIN` to a fresh provisioning operation. Use a lowercase registered sender domain that is also the current envelope domain. The operation repeats the signed proof and checks the host A, PTR and HELO SPF using the same controls as the console. It leaves delivery paused. Readiness additionally requires the authorized IP in the active shared policy and a passing envelope SPF preview for that domain. A failed readiness check after the transaction does not undo the grant. Check DNS and remove the temporary setting after review. Leave automatic DNS publishing disabled for manual DNS management.

An operator with access to the deployed container can stop outgoing delivery through one exit without a console session. Run `node pause.js OPERATION_ID/HOSTNAME,IPV4` inside it with a fresh 32-character lowercase hexadecimal ID. It does the same as Pause in the console, works once for each ID and records a private audit entry in config. SPF authorization, SMTP submission, bounce intake and other exits do not change. Enabling delivery again still needs the console.

## Native delivery reports

The controller defaults to BOUNCE_MODE=aligned. Each recipient gets a random 192-bit local token under bounce followed by the sender domain. For alice@example.org the return path is b-TOKEN@bounce.example.org. All verified receiving exits can process reports regardless of which node sent the message. BOUNCE_EXITS can restrict the receiver pool to a comma-separated list of verified hostnames. A paused exit can receive reports. Outbound authorization stays separate.

1. Install the [native receiver](https://github.com/alstra-solutions/MailTunnel-Exit#native-bounce-receiver) on each receiving exit. Allow inbound TCP 25 and 443 and outbound HTTPS to this controller. Keep requests to /bounce-report out of body logs, tracing and disk buffers.
2. At the bounce name publish one MX for each eligible exit, with a direct DNS-only IPv4 address, no aliases or extra IPv6 addresses, and a valid STARTTLS certificate for each MX host. Priority zero with a hostname is valid. A single dot target is a null MX. Check for wildcard parking aliases and remove only a conflicting explicit alias. Publish one SPF TXT authorizing the outbound IPs or including the shared policy. DNS Health shows the proposed values and detects conflicting aliases.
3. Keep sending paused while testing. Verify signed listener readiness and external SMTP STARTTLS for each hostname. The listener probe checks the running process. It cannot establish Internet ingress. New deliveries wait on DNS and signed checks. Aligned subdomains require relaxed SPF alignment. Keep aligned DKIM for strict policies or when using BOUNCE_MODE=shared with BOUNCE_DOMAIN on a dedicated service domain.
4. To retain the former envelope behavior set BOUNCE_MODE=mailbox. Existing mailbox scanning stays available for old tagged reports. Changing the active native domain or disabling native ingestion can prevent processing outstanding reports. Drain first.

Only null-sender, single-recipient, TLS delivery reports matching a stored token and Final-Recipient are eligible. The controller challenges a registered exit with a signed digest of its pending request over pinned HTTPS. The controller commits a normalized delivery report and Activity event once per recipient, action and enhanced status before acknowledgement. No raw report is retained on exits. Recipients may see the return path. A token does not authenticate the reporting MTA. Both native and IMAP reports require a valid full-body DKIM signature from the exact recipient domain, using a mailer-daemon or postmaster identity, covering From, the exact tagged To and Content-Type. The verifier rejects test keys, partial signatures and ambiguous headers. Unsigned or untrusted reports appear as unverified_dsn for review and cannot suppress, retry or change delivery state. A later authenticated report can upgrade an unverified receipt once. Only authenticated failed 5.1.1 reports automatically suppress an invalid recipient. Temporary delays never suppress. Human-readable notices, complaints and SMTPUTF8 reports are outside the native parser. Authenticated IMAP abuse reports can also suppress.

For the signed test use an empty disposable PostgreSQL database named bouncetest on loopback and a sibling exit checkout. Set TEST_BOUNCE_PEM to a combined key and certificate valid for second.example.org and controller.example.org and NODE_EXTRA_CA_CERTS to the fixture certificate. Run node --test tests/bounce.test.js. The test uses local TLS listeners only.

DNS Health also runs an authenticated listener check and certificate-verified SMTP STARTTLS on port 25 from the controller. It never submits a message. An operator can set CHECK_PAUSED_RECEIVERS=true for one restart to expose a coarse aggregate signed and STARTTLS result in /health only when all receivers are paused and authorized. Remove this setting after checking. A controller egress block can fail this probe even when the receiver is accessible from other networks.

To enable automatic shared SPF management for an already published record, an operator may use a fresh provisioning ID with the suffix /managed/SENDER_DOMAIN in place of /spf/SENDER_DOMAIN. This operation requires a registered sender and an existing paused, verified and authorized exit. It checks the signed probe, service DNS and exact ownership-marked Cloudflare TXT with read-only requests. Any discrepancy refuses the opt-in. The audit and opt-in are committed together. Remove the temporary provisioning setting after readiness succeeds. Future reconciliations use the existing scoped token.

### Complaint handling and tests

1. Deploy the controller, then upgrade all native receivers using the exit runbook. Check each bounce domain in DNS Health. Publish MX pointing to the DNS-only receiver A record, with SPF and no CNAME. Keep the sender's existing mail routing. Maintain monitored abuse and postmaster mailboxes at the sender's provider (RFC 2142), ISP complaint registrations and working unsubscribe handling. These features do not replace provider spam reporting or one-click unsubscribe.
2. Native receivers accept abuse at each configured bounce domain over STARTTLS, up to 512 KiB. The controller adds a signed X-Abuse-Contact after every eligible receiver advertises support. Aligned mode adds DKIM-signed CFBL-Address and CFBL-Feedback-ID (experimental RFC 9477). Shared and external mailbox modes omit CFBL. Forward the sender's abuse alias through a trusted provider if appropriate. External mailbox mode requires a separately monitored abuse contact.
3. Every delivery has a signed X-Report-Abuse URL and, unless turned off under Settings → Report abuse link, an untracked report footer with the same URL. The setting is on by default and read at each send attempt, so it also applies to queued mail and retries. The headers, abuse mailbox, feedback intake, report page and earlier links work in both states. The random per-attempt reference is in the URL fragment. Only its digest is kept for lookup. Reports require a same-origin confirmation POST, never a GET. Links can be forwarded, so possession alone does not authenticate the reporter. Correlation expires 90 days after queue creation. Keep proxies from logging request bodies or caching report pages.
4. Review Complaints daily. RFC 5965 reports need multipart/report, a feedback-report part with version, user agent and feedback type, and the original message or its headers. CFBL IDs link to one delivery in the matching domain. Unknown and redacted references remain unlinked. No attachments are opened or retained. Ordinary reports keep up to 600 characters of subject and plain text with best-effort redaction for 30 days. Treat this text as sensitive. CSV excludes notes, tokens and full recipient addresses. Protect database backups and restrict admin access.
5. Compare the masked destination and reference with Activity. Investigate compromised credentials and stop abusive traffic. Direct and native ARF reports never automatically suppress. Only linked abuse, virus or fraud reports permit a confirmed global suppression. Dismiss unrelated reports. Not-spam reports never undo suppression. Preserve independent ISP channels and the existing authenticated legacy IMAP rules. Total reports include distinct channels, unlinked reports and corrections. Linked delivery counts deduplicate across channels.
6. Deliverability Tester checks a saved identity against its published domain DKIM key. Send test email submits one generated message through the normal queue. It may wait for DNS or an enabled exit. The Maileroo results URL grants access to third parties, so keep it private. A test may expose headers and report links to the provider.

Run TEST_REPORTS=1 with DATABASE_URL pointing to a fresh loopback PostgreSQL database named reportfixture and run node --test tests/features.test.js. The signed bounce fixture also checks ordinary abuse mail. No live test message is required.

### Single-controller maintenance window

For a brief exit restart, set MAINTENANCE_UNTIL_MS to an absolute Unix deadline in milliseconds no more than ten minutes ahead and redeploy the single controller. Until expiry it rejects queue submission temporarily (SMTP 451, HTTP 503) and skips dispatch. Existing receiver callbacks continue. Check /health for a fresh maintenance check with idle, enabled and signed true before restarting an exit. Idle excludes queued, deferred, unknown and sending work. Recheck signed and abuse after restart. Remove the setting and redeploy. The deadline expires independently of redeployment and never changes exit authorization. An absent maintenance object means no hold.

### Disposable domains

The controller always checks the recipient domain and each parent at label boundaries, ignoring case and the DNS root dot and converting internationalized names to ASCII. It rejects the whole Maileroo API request (including bulk, templates, To, Cc and Bcc) with HTTP 422 and a message naming the blocked address. SMTP returns 550 5.7.1 at RCPT TO. Listmonk and other clients can continue with accepted envelope recipients. Retry and scheduled deliveries are checked again before dispatch.

Open **Disposable domains** for the active count, source, last attempt, last successful refresh, error details, manual refresh and TXT or JSON downloads. Activity and the dashboard count disposable_domain refusals separately from recipient suppressions. Rejections store the sender, recipient, time and channel without message content. No exit update or DNS setup is needed.

The bundled [groundcat/disposable-email-domain-list](https://github.com/groundcat/disposable-email-domain-list) snapshot is distributed under the [MIT license](disposable/LICENSE), copyright 2019 yzyjim. The controller initializes PostgreSQL from the bundled TXT file offline. It checks the upstream [TXT](https://github.com/groundcat/disposable-email-domain-list/raw/master/domains.txt) daily and generates the equivalent [JSON string array](https://github.com/groundcat/disposable-email-domain-list/raw/master/domains.json) from the same active entries. Fetches require HTTPS, HTTP 200, no redirects, at most 2 MiB and 15 seconds. Failed validation keeps the last good list. Duplicates, malformed entries, lists under 10,000 or over 100,000 entries and drops greater than 20% against the active or bundled count are rejected.

Run node --test tests/disposable.test.js for offline checks. To exercise the authenticated endpoints, start a local controller on an empty loopback PostgreSQL database named disposabletest with no exits. Set ORIGIN to its HTTP address on 127.0.0.1, SMTP_PORT to its implicit TLS port and TEST_DISPOSABLE to the fixture CA path for a certificate covering second.example.org. Use the same DATABASE_URL and ORIGIN for the test. SMTP resets before DATA.
## Submit through a paired exit

Verify the node on **Exit Nodes**, then follow the submission installer shown
there. Use the DNS-only exit service hostname with its A record and matching
provider PTR. Caddy issues the certificate for the exit hostname. Allow inbound
TCP 465, 587 and 2525 on the VPS and in the provider firewall.

Use **Enable submission** for that exit. DNS Health shows which of its SMTP
ports respond with a valid certificate. In the client, use the same SMTP
credential, From address and TLS verification you use for the controller.
Choose implicit TLS on 465 or STARTTLS on 587 or 2525. The SMTP credentials
page lists the reachable exit endpoints. The controller still validates and
queues every accepted message, and Activity shows the submission exit.

Any From address on an added domain is accepted once the domain's DKIM record
is published. Add a subdomain separately to send from it. Identities are
optional saved senders for the tester. A credential limited to certain domains
stays limited. The envelope sender may differ from From because MailTunnel
always uses its own return path.

Custom headers pass through unchanged, including X-*, List-*, Feedback-ID,
Precedence, Auto-Submitted, Organization, Sender, Reply-To and References.
Raw UTF-8 values are encoded. MailTunnel writes its own Message-ID, MIME
structure, DKIM signature and CFBL fields, and drops Bcc, Return-Path, Received,
ARC, earlier authentication results and X-Maileroo-* control fields. Your own
X-Report-Abuse and X-Abuse-Contact replace the generated ones. Only malformed
headers, a second From field, lines over 998 characters that cannot be folded
and header blocks over 256 KB are refused.

Listmonk does not retry a message after any SMTP error reply, so bursts wait
instead of being refused. A credential is paced to 600 messages a minute through
exits after a burst of 60. An exit takes 64 connections, 32 from one address,
and holds three messages over 256 KB at a time while others wait. Delivery from
the queue is separate and slower. Pause campaigns before redeploying, because
messages submitted during a restart get a temporary error.

A refused message gets the same reason through an exit and on the controller,
for example `550 5.7.1 Sender domain example.com is not added in MailTunnel`.
Activity lists it as refused, or refused_temporarily for 4xx replies, with the
reason, sender, recipient, credential and exit, but no subject or content.
Entries are removed after 30 days. Failed logins get only a generic reply.

Set `PUBLIC_CONTROLLER_SMTP=false` when the controller's SMTP endpoint is
private. The SMTP credentials page then shows only reachable exit endpoints.
The setting affects client setup instructions. The controller listeners stay on.
