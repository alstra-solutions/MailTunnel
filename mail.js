import { permits } from "./applications.js";
import { SMTPServer } from "smtp-server";
import { simpleParser } from "mailparser";
import { ImapFlow } from "imapflow";
import nodemailer from "nodemailer";
import { find, hash, get, one, suppress, smtpHost } from "./db.js";
import { prepare, enqueue } from "./queue.js";
import { lookup, safe, domain } from "./dns.js";
async function credentialFor(username) {
  let row = await one(
    "select id,detail from resources where kind='Applications' and detail->>'smtp_username'=$1",
    [username],
  );
  if (row) return { ...row.detail, id: row.id, hash: row.detail.smtpHash };
  return find("SMTP", username);
}
export function submission(pem, secure = true) {
  let server = new SMTPServer({
    name: smtpHost,
    secure,
    minVersion: "TLSv1.2",
    hideENHANCEDSTATUSCODES: false,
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
        .catch(() => cb(Error("Unavailable")));
    },
    onData(stream, s, cb) {
      let chunks = [];
      stream.on("data", (b) => {
        if (!stream.sizeExceeded) chunks.push(b);
      });
      stream.on("error", () => cb(Error("Invalid stream")));
      stream.on("end", async () => {
        try {
          if (stream.sizeExceeded || !s.user) throw Error();
          let m = await simpleParser(Buffer.concat(chunks), {
            skipHtmlToText: true,
            skipTextToHtml: true,
            skipImageLinks: true,
          });
          if (
            m.from?.value.length !== 1 ||
            m.from.value[0].address.toLowerCase() !==
              s.envelope.mailFrom.address.toLowerCase()
          )
            throw Error();
          let headers = {};
          for (let [k, v] of m.headers)
            if (
              (k.startsWith("x-") || k.startsWith("list-")) &&
              typeof v === "string"
            )
              headers[k] = v;
          let credential = await credentialFor(s.user);
          if (!credential || credential.hash !== s.credentialHash)
            throw Error();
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
              reference_id: headers["x-maileroo-ref-id"],
              attachments: m.attachments.map((a) => ({
                content: a.content.toString("base64"),
                file_name: a.filename || "file",
                content_type: a.contentType,
                inline: !!a.cid,
              })),
            },
            credential.application ? "app:" + credential.id : "smtp:" + s.user,
            s.envelope.rcptTo.map((r) => r.address),
          );
          if (!permits(credential, s.remoteAddress, job.sender, job.recipients))
            throw Error();
          await enqueue([job]);
          cb(null, "Queued " + job.ref);
        } catch {
          cb(
            Object.assign(Error("Submission rejected"), { responseCode: 554 }),
          );
        }
      });
    },
  });
  server.on("error", () => console.error("Submission service error"));
  return server;
}
export async function dsn(source, address) {
  let message = await simpleParser(source, { keepDeliveryStatus: true });
  if (
    message.headers.get("content-type")?.params?.["report-type"] !==
    "delivery-status"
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
    for (let attachment of message.attachments.filter(
      (a) => a.contentType === "message/delivery-status",
    )) {
      for (let block of attachment.content.toString().split(/\r?\n\r?\n/)) {
        let recipient = block
            .match(/^Final-Recipient:\s*rfc822;\s*(\S+)/im)?.[1]
            ?.toLowerCase(),
          status = block.match(/^Status:\s*(5\.\d+\.\d+)\s*$/im)?.[1];
        if (!recipient || !status || !/^Action:\s*failed\s*$/im.test(block))
          continue;
        let hit = await one(
          "update deliveries set state='bounced',events=events||$3::jsonb where left(id,24)=$1 and recipient=$2 and state in ('accepted','unknown') returning id",
          [
            token,
            recipient,
            JSON.stringify([{ state: "bounced", status, time: new Date() }]),
          ],
        );
        if (hit && status === "5.1.1") await suppress(recipient, status);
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
