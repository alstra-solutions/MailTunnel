import { checkRecipients, DisposableError } from "./disposable.js";
import { authenticatedReport, recordReport } from "./report-trust.js";
import { submissionError } from "./retry.js";
import { denial } from "./applications.js";
import { Refusal } from "./refusal.js";
import { SMTPServer } from "smtp-server";
import { simpleParser } from "mailparser";
import { ImapFlow } from "imapflow";
import nodemailer from "nodemailer";
import { q, random, find, hash, get, one, smtpHost } from "./db.js";
import { prepare, enqueue, email } from "./queue.js";
import { lookup, safe, domain } from "./dns.js";
async function credentialFor(username) {
  let row = await one(
    "select id,detail from resources where kind='Applications' and detail->>'smtp_username'=$1",
    [username],
  );
  if (row) return { ...row.detail, id: row.id, hash: row.detail.smtpHash };
  return find("SMTP", username);
}
// Called only for authenticated sessions. Stores no subject or content, and a
// failed insert never changes the SMTP reply.
async function recordRefusal(
  { user, submissionExit, envelope },
  { responseCode, message },
  sender = envelope?.mailFrom?.address,
  recipients = (envelope?.rcptTo || []).map((r) => r.address),
) {
  console.warn("Submission refused", responseCode, message.split(" ")[0]);
  const listed = recipients.slice(0, 5).join(", ");
  const more = recipients.length - 5;
  await q(
    "insert into submission_refusals(sender,recipient,credential,code,reason,submission_exit) values($1,$2,$3,$4,$5,$6)",
    [
      sender?.slice(0, 320),
      (more > 0 ? listed + " and " + more + " more" : listed).slice(0, 1600),
      user,
      responseCode,
      message,
      submissionExit,
    ],
  ).catch(() => console.error("Refusal record unavailable"));
}
export function submission(pem, secure = true) {
  let server = new SMTPServer({
    name: smtpHost,
    secure,
    minVersion: "TLSv1.2",
    onConnect(session, cb) {
      if (secure) return cb();
      // smtp-server couples AUTH command support to the EHLO capability and
      // to its relay guard. Keep AUTH enabled so its pre-TLS rejection applies.
      const connection = [...server.connections].find(
        (c) => c.session === session,
      );
      if (!connection) return cb(Error("SMTP connection unavailable"));
      const send = connection.send.bind(connection);
      connection.send = (code, data, ...args) => {
        if (!connection.secure) {
          if (code === 250 && Array.isArray(data))
            data = data.filter((line) => !line.startsWith("AUTH "));
          if (code === 538) data = "5.7.11 Must issue STARTTLS first";
        }
        return send(code, data, ...args);
      };
      cb();
    },
    hideDSN: true,
    // Let the controller validate a final DNS root dot before policy checks.
    lenientAddressParsing: true,
    hideSMTPUTF8: true,
    hideREQUIRETLS: true,
    socketTimeout: 300000,
    onMailFrom(address, session, cb) {
      if (
        address.args?.SMTPUTF8 ||
        address.args?.REQUIRETLS ||
        address.args?.RET ||
        address.args?.ENVID
      )
        return cb(
          Object.assign(Error("5.5.4 Unsupported MAIL parameter"), {
            responseCode: 555,
          }),
        );
      if (address.address)
        try {
          email(address.address);
        } catch {
          const error = new Refusal(553, "5.1.7 Invalid sender");
          if (session.user) recordRefusal(session, error, address.address, []);
          return cb(error);
        }
      cb();
    },
    onRcptTo(address, session, cb) {
      if (address.args?.NOTIFY || address.args?.ORCPT)
        return cb(
          Object.assign(Error("5.5.4 Unsupported RCPT parameter"), {
            responseCode: 555,
          }),
        );
      if (!session.user)
        return cb(
          Object.assign(Error("5.7.0 Authentication required"), {
            responseCode: 530,
          }),
        );
      try {
        email(address.address);
      } catch {
        const error = new Refusal(553, "5.1.3 Invalid recipient");
        recordRefusal(session, error, undefined, [address.address]);
        return cb(error);
      }
      checkRecipients(
        [address.address],
        session.envelope.mailFrom?.address,
        "smtp",
        session.submissionExit,
      ).then(
        () => cb(),
        (error) => {
          const blocked = error instanceof DisposableError;
          cb(
            Object.assign(
              Error(
                blocked
                  ? "5.7.1 " + error.message
                  : "4.3.0 Recipient check unavailable",
              ),
              { responseCode: blocked ? 550 : 451 },
            ),
          );
        },
      );
    },
    // smtp-server otherwise prepends 5.1.1 to every 550, including policy refusals.
    hideENHANCEDSTATUSCODES: true,
    allowInsecureAuth: false,
    key: pem,
    cert: pem,
    size: 24e6,
    logger: false,
    disableReverseLookup: true,
    disabledCommands: secure ? ["STARTTLS"] : [],
    authMethods: ["PLAIN", "LOGIN"],
    onAuth(auth, session, cb) {
      if (!session.secure) return cb(Error("TLS required"));
      credentialFor(auth.username)
        .then((d) =>
          d?.hash === hash(auth.password)
            ? ((session.credentialHash = d.hash),
              cb(null, { user: auth.username }))
            : cb(Error("Invalid credentials")),
        )
        .catch(() =>
          cb(Object.assign(Error("4.3.0 Authentication unavailable"), {
            responseCode: 454,
          })),
        );
    },
    onData(stream, s, cb) {
      let chunks = [];
      stream.on("data", (b) => {
        if (!stream.sizeExceeded) chunks.push(b);
      });
      stream.on("error", () =>
        cb(
          Object.assign(Error("4.3.0 Message transfer failed"), {
            responseCode: 451,
          }),
        ),
      );
      stream.on("end", async () => {
        let from;
        try {
          if (stream.sizeExceeded)
            throw Object.assign(Error(), { status: 413 });
          if (!s.user) throw new Refusal(530, "5.7.0 Authentication required");
          let m = await simpleParser(Buffer.concat(chunks), {
            skipHtmlToText: true,
            skipTextToHtml: true,
            skipImageLinks: true,
          }).catch(() => {
            throw new Refusal(554, "5.6.0 Message could not be parsed");
          });
          from = m.from?.value?.[0]?.address;
          if (m.from?.value?.length !== 1 || !from)
            throw new Refusal(
              554,
              "5.6.0 Message must have exactly one From address",
            );
          const envelopeFrom = s.envelope.mailFrom?.address || "";
          if (from.toLowerCase() !== envelopeFrom.toLowerCase())
            throw new Refusal(
              550,
              `5.7.1 From address ${from} must match the envelope sender ${envelopeFrom || "(empty)"}. Remove any custom Return-Path`,
            );
          let headers = {};
          for (let [k, v] of m.headers)
            if (
              (k.startsWith("x-") || k.startsWith("list-")) &&
              typeof v === "string"
            )
              headers[k] = v;
          // Mailparser groups List-* fields into structured values. Preserve the
          // original URI brackets and unfold only legal continuation lines.
          for (const { key, line } of m.headerLines) {
            if (!/^list-(unsubscribe(-post)?|help|id)$/.test(key)) continue;
            headers[key] = line
              .slice(line.indexOf(":") + 1)
              .replace(/\r?\n[ \t]+/g, " ")
              .trim();
          }
          let credential = await credentialFor(s.user);
          if (!credential || credential.hash !== s.credentialHash)
            throw new Refusal(
              550,
              "5.7.1 SMTP credential was changed or removed during this session",
            );
          let job = await prepare(
            {
              from: m.from.value[0],
              to: m.to?.value,
              cc: m.cc?.value,
              reply_to: m.replyTo?.value,
              plain: m.text,
              html: m.html,
              subject: m.subject,
              headers,
              tracking:
                headers["x-maileroo-track"] == null
                  ? undefined
                  : headers["x-maileroo-track"] === "yes",
              tags: Object.fromEntries(
                Object.entries(headers)
                  .filter(([key]) => key.startsWith("x-tag-"))
                  .map(([key, value]) => [key.slice(6), value]),
              ),
              reference_id: /^[a-f0-9]{24}$/i.test(headers["x-maileroo-ref-id"])
                ? headers["x-maileroo-ref-id"]
                : undefined,
              attachments: m.attachments.map((a) => ({
                content: a.content.toString("base64"),
                file_name: a.filename || "file",
                content_type: a.contentType,
                inline: !!a.cid,
                content_id: a.cid,
              })),
            },
            credential.application ? "app:" + credential.id : "smtp:" + s.user,
            s.envelope.rcptTo.map((r) => r.address),
            s.submissionExit,
          );
          const denied = denial(
            credential,
            s.remoteAddress,
            job.sender,
            job.recipients,
          );
          if (denied) throw new Refusal(550, "5.7.1 " + denied);
          job.routingCustomer = "smtp:" + s.user;
          await enqueue([job]);
          cb(null, "Queued " + job.ref);
        } catch (error) {
          if (error instanceof DisposableError)
            return cb(
              Object.assign(Error("5.7.1 " + error.message), {
                responseCode: 550,
              }),
            );
          const { responseCode, message } = submissionError(error);
          if (s.user) await recordRefusal(s, { responseCode, message }, from);
          cb(Object.assign(Error(message), { responseCode }));
        }
      });
    },
  });
  server.on("error", () => console.error("Submission service error"));
  return server;
}
export async function dsn(source, address, resolve) {
  let message = await simpleParser(source, { keepDeliveryStatus: true });
  let type = message.headers.get("content-type");
  let format = type?.params?.["report-type"];
  if (
    type?.value !== "multipart/report" ||
    !["feedback-report", "delivery-status"].includes(format)
  )
    return;
  let [user, host] = address.split("@");
  for (let { address: target } of message.to?.value || []) {
    let token = target
      .toLowerCase()
      .slice(user.length + 1)
      .split("@")[0];
    if (
      !/^[a-f0-9]{24}$/.test(token) ||
      target.toLowerCase() !== user + "+" + token + "@" + host
    )
      continue;
    for (let part of message.attachments.filter(
      (a) => a.contentType === "message/" + format,
    )) {
      for (let block of part.content.toString().split(/\r?\n\r?\n/)) {
        let feedback = format === "feedback-report";
        let recipient = (
          feedback
            ? block.match(
                /^Original-Rcpt-To:[ \t]*(?:rfc822;[ \t]*)?<?([^\s>]+)>?/im,
              )
            : block.match(/^Final-Recipient:[ \t]*rfc822;[ \t]*(\S+)/im)
        )?.[1]?.toLowerCase();
        if (!recipient) continue;
        let status = block.match(
          /^Status:[ \t]*([245]\.\d+\.\d+)[ \t]*$/im,
        )?.[1];
        let action = block
          .match(/^Action:[ \t]*(failed|delayed|delivered)[ \t]*$/im)?.[1]
          ?.toLowerCase();
        let state;
        if (feedback && /^Feedback-Type:[ \t]*abuse[ \t]*$/im.test(block)) {
          state = "complained";
          status = "abuse";
        } else if (!feedback && action === "failed" && status?.startsWith("5."))
          state = "bounced";
        else if (!feedback && action === "delayed" && status?.startsWith("4."))
          state = "delayed";
        else if (
          !feedback &&
          action === "delivered" &&
          status?.startsWith("2.")
        )
          state = "delivered";
        else continue;
        const delivery = await one(
          "select id from deliveries where left(id,24)=$1 and recipient=$2 and bounce_hash is null and state in ('accepted','delayed','delivered','unknown','bounced','complained')",
          [token, recipient],
        );
        if (!delivery) continue;
        const trusted = await authenticatedReport(
          source,
          message,
          target.toLowerCase(),
          recipient,
          resolve,
        );
        if (feedback)
          await q(
            `insert into complaints(id,fingerprint,delivery,channel,category,resolution,reviewed)
        values($1,$2,$3,'imap','abuse',$4,case when $5 then now() end)
        on conflict(fingerprint) do update set resolution='authenticated',reviewed=now() where $5`,
            [
              random(12),
              hash("imap:" + delivery.id),
              delivery.id,
              trusted ? "authenticated" : "pending",
              trusted,
            ],
          );
        await recordReport(
          delivery.id,
          feedback ? "abuse" : action,
          status,
          trusted,
        );
      }
    }
  }
}
async function connection(host, user, pass) {
  let [ip] = await lookup(domain(host), "A");
  if (!safe(ip)) throw Error();
  return {
    host: ip,
    secure: true,
    tls: { servername: host, rejectUnauthorized: true },
    auth: { user, pass },
    logger: false,
  };
}
export async function scan(test = false, connect = connection) {
  let m = await get("Mailbox");
  if (!m) return;
  if (test && m.smtp)
    await nodemailer
      .createTransport({
        port: 465,
        ...(await connect(m.smtp, m.smtpUser, m.smtpPassword)),
      })
      .verify();
  let client = new ImapFlow({
    port: 993,
    ...(await connect(m.imap, m.user, m.password)),
  });
  client.on("error", () => {});
  await client.connect();
  try {
    await client.mailboxOpen("INBOX", { readOnly: true });
    for await (let item of client.fetch(
      { seen: false, smaller: 2000000 },
      { source: true },
    ))
      await dsn(item.source, m.address);
  } finally {
    await client.logout();
  }
}
