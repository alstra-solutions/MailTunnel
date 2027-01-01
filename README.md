# MailTunnel

Single-administrator submission service with a PostgreSQL queue, user-verifying passkeys, a React/shadcn console and separate [stateless exits](https://github.com/alstra-solutions/MailTunnel-Exit). The controller never connects directly to recipient SMTP servers.

## Deployment

Use Docker Compose or an EasyPanel Git Compose service on main. Route HTTPS to app port 3000. Publish implicit TLS on 465 and 2465 to container 2465, STARTTLS on 587 and 2525 to 2587. Keep PostgreSQL private. Allow TCP 853 to the encrypted resolvers and outbound HTTPS. Use private environment variables.

- ORIGIN is the canonical HTTPS URL. SMTP_HOST is a DNS-only hostname. PUBLIC_IP is the service IPv4.
- SMTP_PEM is base64 of a concatenated private key and full certificate chain for initial startup. To automate renewal set SMTP_ACME=true after accepting the Let's Encrypt subscriber agreement. Route TCP 443 with an exact HostSNI rule for SMTP_HOST in TLS passthrough mode to the implicit TLS listener. Do not terminate TLS at the proxy. This also allows implicit TLS clients with SNI to connect on 443. The service handles tls-alpn-01 challenges, stores the account and certificate in PostgreSQL, checks twice daily and reloads both listeners when issuing or renewing within 30 days of expiry. Monitor /health and certificate expiry. Keep the bootstrap certificate protected.
- POSTGRES_PASSWORD is random hexadecimal. Encrypt and restrict database volumes, backups and environment configuration. Message content, credentials for external mailboxes, signing keys, attachments and activity are retained centrally.
- ENROLL_HASH is the lowercase SHA-256 hex digest of a random 32-byte enrollment token represented as hex, hashed without a newline. Keep the original token offline. Register a user-verifying passkey over HTTPS. Only one registration can win the database insert. Sessions expire after eight hours or a restart.
- UPDATE_HOOK optionally points to an HTTPS POST webhook scoped to redeploy this Git checkout. No Docker socket is needed. TRUSTED_PROXY optionally identifies one immediate proxy address which must strip spoofed Cloudflare headers and accept only Cloudflare traffic. Leave unset otherwise.

Start with docker compose up -d --build. Register sender domains and exact identities. Configure an IMAP mailbox supporting plus addressing for DSNs. External SMTP settings verify credentials only. For Listmonk select TLS and PLAIN, the generated credential, the exact identity and an accessible implicit TLS port. Maintain consent and unsubscribe handling in the sending application.

## Pairing and DNS

Use the public Ed25519 SPKI from Exit Nodes or /.well-known/mailtunnel-controller.pub over authenticated HTTPS. Pin this key on each exit. Add the DNS-only hostname and public IPv4 in Exit Nodes. New and unverified legacy entries cannot deliver. Verify sends a signed challenge probe without email. Authorize SPF checks A, PTR, HELO SPF and the signature while keeping a new exit paused. DNS Health then previews records. Enable only after reviewing the queue. Pause stops new dispatches and preserves the SPF authorization. Revoke SPF also pauses the exit. In-flight transactions may complete.

The envelope domain is the mailbox domain when configured, otherwise each sender domain. Keep one SPF TXT record at each envelope domain. Both options retain existing senders and the terminal qualifier.

- Direct flattening expands positive IP and include terms into a snapshot, with zero DNS lookups when fully expanded. Refresh snapshots after upstream changes. Existing a, mx and exists terms remain dynamic and are explicitly identified.
- A stable include of _spf followed by the service domain consumes one additional lookup. Publish the shared record before including it. Existing includes remain intact. The preview refuses a new include over ten lookup terms and rejects cycles, conflicting qualifiers, unsupported policies, duplicate SPF records and unsafe rewrites. Review complex mechanisms, void lookups and DNS packet sizes separately.
- Optional automation requires CF_SPF_ZONE_ID, CF_SPF_TOKEN with DNS edit limited to the service zone, and CF_SPF_WRITE=true. Enable publishing in SPF Flattening. The worker reconciles only the shared TXT record every five minutes. It refuses existing unmarked policies, CNAMEs, duplicates and content over 255 bytes. Never supply a global key. The application never edits envelope domains. A paused but explicitly SPF-authorized exit remains in the record until revoked.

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

MX acceptance does not confirm inbox placement. Tracking is optional and susceptible to proxy activity. Eligible permanent recipient failures and correlated failed DSNs with 5.1.1 suppress the address. IMAP scans unread reports below 2 MB. Token-correlated delayed, delivered and failed DSNs and ARF abuse reports update the matching recipient only. Uncorrelated complaint feeds and aggregate reports are unsupported. Eligible temporary failures back off from 30 minutes to three hours with 43 total attempts by default. RETRY_MINUTES, RETRY_MAX_MINUTES and RETRY_ATTEMPTS control these bounds. Enhanced 4.7 policy responses stop. Ambiguous transport outcomes stop in unknown. A serial worker limits throughput. DNS or exit issues may leave work queued. Mail routing uses encrypted DNS only with no implicit A fallback. Operational controls such as Docker discovery and deployment hooks use platform networking. No full RFC conformance is claimed.

## Tests

Use Node 24+, npm ci, npm run build and npm test. For integration use only a disposable PostgreSQL database with no exits, a local service with the same ORIGIN and DATABASE_URL as the tests and a disposable certificate. TEST_QUEUE=1 enables API, TLS, STARTTLS, suppression and scope tests. TEST_SMTP_PORT and TEST_STARTTLS_PORT default to 2466 and 2587. Public MX lookups occur. Never connect this fixture to a production exit.

For the additional fixtures clone the exit repo alongside this checkout. Use an isolated database named queuefixture with no other delivery worker running. Submit a local Listmonk message with SMTP username listmonk first. Set TEST_FIXTURE_PEM to a disposable combined PEM valid for exit.example.org and loopback, SMTP_HOST to exit.example.org and NODE_EXTRA_CA_CERTS to the fixture certificate. TEST_MAIL_PASSWORD enables GreenMail with postmaster@example.org on local ports 13465 and 13993. The tests use a signed HTTPS exit and a controlled STARTTLS sink, mock update hooks, ALPN challenge, event signature and IMAP report replay. Destroy the disposable database after testing.

### Pairing an existing exit

Open Exit Nodes after signing in. Use the fragment `#pair=HOSTNAME,IPV4` on the console URL. Substitute your own DNS-only hostname and public IPv4. The fragment only fills the review form. Confirm Add and then select Verify. The exit already trusts the controller public key. HTTPS authenticates the exit. No separate exit key is entered. Verification leaves delivery and SPF authorization unchanged.

Deployment operators can instead set PROVISION_PAUSED_EXIT for one deployment to a fresh 32-character lowercase hexadecimal operation ID, a slash, then the hostname and IPv4 separated by a comma. Use an existing registered controller and an installed exit only. The startup operation checks the A record and runs a signed probe. A successful transaction records a private audit entry in config and a verified paused exit with SPF authorization off. Container readiness independently reads both records while this setting is present. Check readiness and then remove the setting and redeploy. Reusing the same ID cannot recreate a deleted entry or change its address. A conflicting entry, active node or existing SPF grant is refused.
