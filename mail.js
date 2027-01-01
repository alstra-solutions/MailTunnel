import { submissionError } from "./retry.js";
import { permits } from "./applications.js";
import { SMTPServer } from "smtp-server";
import { simpleParser } from "mailparser";
import { ImapFlow } from "imapflow";
import nodemailer from "nodemailer";
import { find, hash, get, one, smtpHost } from "./db.js";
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
    hideDSN: true,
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
      cb();
    },
    onRcptTo(address, session, cb) {
      if (address.args?.NOTIFY || address.args?.ORCPT)
        return cb(
          Object.assign(Error("5.5.4 Unsupported RCPT parameter"), {
            responseCode: 555,
          }),
        );
      cb();
    },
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
          if (stream.sizeExceeded)
            throw Object.assign(Error(), { status: 413 });
          if (!s.user) throw Error();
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
          );
          if (!permits(credential, s.remoteAddress, job.sender, job.recipients))
            throw Error();
          await enqueue([job]);
          cb(null, "Queued " + job.ref);
        } catch (error) {
          const { responseCode, message } = submissionError(error);
          cb(Object.assign(Error(message), { responseCode }));
        }
      });
    },
  });
  server.on("error", () => console.error("Submission service error"));
  return server;
}
export async function dsn(source, address) {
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
        let reason =
          state === "complained" || status === "5.1.1" ? status : null;
        await one(
          `with changed as (
        update deliveries set state=$3,events=events||$4::jsonb where left(id,24)=$1 and recipient=$2
        and (state in ('accepted','unknown') or (state='delayed' and $3!='delayed') or (state='delivered' and $3='complained')) returning recipient)
        insert into suppressed(email,reason) select recipient,$5::text from changed where $5::text is not null on conflict do nothing returning email`,
          [
            token,
            recipient,
            state,
            JSON.stringify([{ state, status, time: new Date() }]),
            reason,
          ],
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
