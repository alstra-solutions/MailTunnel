# MailTunnel

Single-administrator submission service with a PostgreSQL queue, passkeys, a React/shadcn console and separate [stateless exits](https://github.com/alstra-solutions/MailTunnel-Exit). No local delivery worker connects to destination SMTP servers.

## Deploy

Use Docker Compose with the included Dockerfile, or create an EasyPanel Git Compose service on main. Route HTTPS to app port 3000. Publish implicit TLS 465 and 2465 to container 2465. Keep PostgreSQL private. Allow outbound TCP 853 to the two configured encrypted resolvers. Configure these variables privately.

- ORIGIN is the canonical HTTPS URL. SMTP_HOST is a DNS-only hostname. PUBLIC_IP is the service IPv4.
- SMTP_PEM is base64 of a concatenated private key and full certificate chain. Renew and redeploy before expiry.
- POSTGRES_PASSWORD is random hexadecimal. Protect database volumes, backups and environment configuration with encryption and restricted access. Message content, mailbox passwords, signing keys, attachments and activity are retained in PostgreSQL.
- ENROLL_HASH is the lowercase SHA-256 hex digest of a random 32-byte enrollment token represented as hex, hashed without a newline. Keep the original token offline. Register a user-verifying passkey over HTTPS. Only one registration can win the database insert. Sessions expire after eight hours or a restart.
- UPDATE_HOOK optionally points to an HTTPS webhook scoped to redeploy this Git checkout. No Docker socket is needed. TRUSTED_PROXY optionally identifies one immediate proxy address which must strip spoofed Cloudflare headers and accept only Cloudflare traffic. Leave unset otherwise.

Start with docker compose up -d --build. Check /health and register a sender domain, its exact identities and a separate exit. Publish each DNS Health record. Configure an IMAP mailbox supporting plus addressing for DSNs. Optional external SMTP settings verify credentials only. Use a dedicated mailbox with a compatible SPF policy. For Listmonk configure SMTP with implicit TLS on 465, PLAIN or LOGIN, the generated password and matching From address. Maintain consent and unsubscribe handling in the sending application.

## Compatibility and limits

| Surface | Coverage |
|---|---|
| Maileroo POST /api/v2/emails | X-Api-Key and Bearer, address objects, To/Cc/Bcc, reply_to, subject, plain/html, selected X and List headers, tags, base64 attachments, tracking, reference_id, scheduled_at |
| /bulk and /template | Atomic bulk up to 500 within size limits, numeric templates, simple escaped dotted variables |
| GET /scheduled and DELETE /scheduled/{reference_id} | Credential-scoped list, page, per_page, domain and cancellation |
| SMTP | Implicit TLS authentication, MIME reconstruction, envelope recipients, X-Maileroo-Ref-ID and X-Maileroo-Track |
| Administration | Resource management, CSV, DNS checks, basic counters and recipient history in console |

This is partial compatibility. Separate Bearer account keys allow basic v1 domains, statistics summary, logs search and suppression list/add/delete by address. Statistics distinguish accepted from delivered. Account filters, resource IDs and complete schemas are missing. No hosted account API parity, inbound routes, event webhooks, dedicated IP provisioning, natural-language scheduling, full template language or exact Maileroo error and pagination schemas. API credentials are instance-wide. Limits include 100 recipients, 15 MB JSON, 13 MB normalized message, 14 MB SMTP and restricted ASCII addresses. SMTP reconstruction may change MIME and inline IDs. SPF expansion supports explicit IP and include mechanisms ending in -all only. DNS checks use direct records and explicit IP SPF. No implicit A fallback, no plaintext DNS fallback for mail routing. Operational controls such as Docker service discovery and deployment hooks use platform networking.

MX acceptance indicates server responsibility, never inbox placement. Tracking is optional and susceptible to proxy activity. A failed 5.1.1 or correlated failed DSN suppresses the recipient. IMAP scans unread reports below 2 MB. No general complaint parsing. Explicit temporary failures back off from 30 minutes with a five-attempt cap. Enhanced 4.7 policy responses stop. Transport ambiguity stops in unknown. A single serial worker limits throughput. Missing DNS or exits can leave work queued. Review the queue before production use. No full RFC conformance or real-provider delivery is claimed.

## Tests

Use Node 24+, npm ci, npm run build and npm test. To run the opt-in integration test use an isolated PostgreSQL database and a local server with no exits, a disposable certificate on SMTP_PORT 2466 and the same ORIGIN and DATABASE_URL as the test process. Set TEST_QUEUE=1 for npm test. It exercises authenticated TLS submission, the v2 payload, scheduled bulk, cancellation, tracking composition and DSN suppression. Public MX lookups occur over encrypted DNS. Test messages must remain isolated. Destroy the disposable database after testing.
