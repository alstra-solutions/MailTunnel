import { hasHeader } from "./headers.js";
import express from "express";
import { rateLimit } from "express-rate-limit";
import { simpleParser } from "mailparser";
import { get, one, q, hash, origin, random } from "./db.js";

export const reviewSQL = `select c.id,c.received,c.channel,c.category,c.resolution,c.reviewed,m.sender,d.ref,
case when d.id is not null then '•••@'||split_part(d.recipient,'@',2) end as destination
from complaints c left join deliveries d on d.id=c.delivery left join messages m using(ref) order by received desc`;

// The setting is absent until an administrator changes it, which means on.
export const reportLink = async () => (await get("ReportLink")) !== false;

export function annotate(body, token, contact, domain, link = true) {
  const url = origin + "/report#" + token;
  // A sender's own abuse headers are kept. The footer link is
  // optional, the headers are not.
  const own = (name) => hasHeader(body, name);
  const headers = { ...body.headers };
  if (!own("X-Report-Abuse")) headers["X-Report-Abuse"] = url;
  if (contact && !own("X-Abuse-Contact")) headers["X-Abuse-Contact"] = contact;
  body.headers = headers;
  if (contact) {
    if (contact.endsWith("@bounce." + domain)) {
      body.headers["CFBL-Address"] = contact + "; report=arf";
      body.headers["CFBL-Feedback-ID"] = token;
    }
  }
  if (!link) return;
  const label = "Report abuse";
  if (body.text) body.text += "\n\n" + label + ": " + url;
  if (body.html) {
    const footer = '<p><a href="' + url + '">' + label + "</a></p>";
    body.html = /<\/body\s*>/i.test(body.html)
      ? body.html.replace(/<\/body\s*>/i, footer)
      : body.html + footer;
  }
}
async function record(channel, category, token, zone, note, fallback) {
  const match =
    /^[a-f0-9]{48}$/.test(token || "") &&
    (await one(
      `select d.id,m.sender from deliveries d join messages m using(ref)
 where complaint_hash=$1 and created>now()-interval '90 days' and state in ('accepted','unknown','delayed','delivered','bounced')`,
      [hash(token)],
    ));
  const delivery =
    match && (!zone || zone === "bounce." + match.sender.split("@")[1])
      ? match.id
      : null;
  if (!delivery && channel === "web") return;
  await q(
    `insert into complaints(id,fingerprint,delivery,channel,category,note) values($1,$2,$3,$4,$5,$6) on conflict(fingerprint) do nothing`,
    [
      random(12),
      hash([channel, category, delivery || fallback].join(":")),
      delivery,
      channel,
      category,
      note,
    ],
  );
}
export async function abuseMail(source, zone) {
  if (typeof source !== "string" || source.length > 699052) return 422;
  const raw = Buffer.from(source, "base64");
  if (!raw.length || raw.length > 524288 || raw.toString("base64") !== source)
    return 422;
  let mail;
  try {
    mail = await simpleParser(raw, {
      skipHtmlToText: true,
      skipTextToHtml: true,
      skipImageLinks: true,
    });
  } catch {
    return 422;
  }
  const type = mail.headers.get("content-type");
  if (type?.value === "multipart/report") {
    if (type.params?.["report-type"] !== "feedback-report") return 422;
    const [feedback, original] = mail.attachments;
    if (
      mail.attachments.length !== 2 ||
      feedback.contentType !== "message/feedback-report" ||
      !["message/rfc822", "text/rfc822-headers"].includes(original.contentType)
    )
      return 422;
    const fields = feedback.content.toString().replace(/\r?\n[ \t]+/g, " ");
    function field(k) {
      const matches = [
        ...fields.matchAll(new RegExp("^" + k + ":[ \\t]*(.+)$", "gim")),
      ];
      return matches.length === 1 ? matches[0][1].trim().toLowerCase() : "";
    }
    const category = field("Feedback-Type");
    if (
      ![
        "abuse",
        "fraud",
        "virus",
        "other",
        "not-spam",
        "auth-failure",
      ].includes(category) ||
      field("Version") !== "1" ||
      !field("User-Agent")
    )
      return 422;
    const headers = original.content
      .toString()
      .split(/\r?\n\r?\n/, 1)[0]
      .replace(/\r?\n[ \t]+/g, " ");
    const ids = [...headers.matchAll(/^CFBL-Feedback-ID:(.*)$/gim)];
    const token = ids.length === 1 ? ids[0][1].replace(/[ \t]/g, "") : "";
    await record("arf", category, token, zone, null, hash(raw));
  } else {
    const note = [
      mail.subject,
      mail.text ||
        (!mail.subject ? "No plain text. Review the sending domain." : ""),
    ]
      .filter(Boolean)
      .join("\n")
      .slice(0, 1200)
      .replace(/[\x00-\x09\x0b-\x1f\u202a-\u202e\u2066-\u2069]/g, " ")
      .replace(/\S+@\S+|https?:\/\/\S+|[a-f0-9]{32,}/gi, "[redacted]")
      .slice(0, 600);
    await record("mail", "manual", null, zone, note, hash(raw));
  }
  return 204;
}
export function publicReports(app) {
  app.get("/report", (req, res) => {
    const nonce = random(16);
    res.set({
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`,
    })
      .send(`<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width, initial-scale=1"><title>Report abuse</title>
 <style nonce="${nonce}">body{font:1rem/1.6 system-ui;max-width:30rem;margin:10vh auto;padding:1rem;color:#292524}button{font:inherit;background:#b93d05;color:white;border:none;padding:.6rem 1rem;border-radius:.6rem}</style>
 <h1>Report abuse</h1><p>Send this message reference to the MailTunnel administrator for review. This does not unsubscribe you. You can also report spam or phishing to your email provider.</p>
 <label><input type=checkbox> I want to report this message as abuse</label><p><button disabled>Confirm report</button></p><p role=status></p>
 <script nonce="${nonce}">const token=location.hash.slice(1),box=document.querySelector("input"),btn=document.querySelector("button"),out=document.querySelector("[role]");
 history.replaceState(null,"","/report");
 if(!/^[a-f0-9]{48}$/.test(token)){box.disabled=true;out.textContent="Open the full link in your email."}
 box.onchange=()=>btn.disabled=!box.checked;
 btn.onclick=async()=>{if(!box.checked)return;box.disabled=btn.disabled=true;
 try{const r=await fetch("/report",{method:"POST",credentials:"omit",headers:{"Content-Type":"application/json"},body:JSON.stringify({token,confirm:true})});if(!r.ok)throw Error();out.textContent="Request received. Valid references are sent for review."}catch{out.textContent="Unable to submit. Try again later.";box.disabled=btn.disabled=false}}</script></html>`);
  });
  app.post(
    "/report",
    rateLimit({ limit: 60, windowMs: 60000 }),
    express.json({ limit: "1kb" }),
    async (req, res) => {
      if (
        req.headers.origin !== origin ||
        req.body?.confirm !== true ||
        typeof req.body.token !== "string" ||
        !/^[a-f0-9]{48}$/.test(req.body.token)
      )
        return res.sendStatus(400);
      await record("web", "abuse", req.body.token);
      res.status(204).end();
    },
  );
}
export async function review({ id, action }) {
  if (!["dismiss", "suppress"].includes(action) || typeof id !== "string")
    throw Error();
  const row = await one(
    `with decided as (
 update complaints set resolution=$2,reviewed=now() where id=$1 and resolution='pending'
 and ($2='dismiss' or (delivery is not null and category in ('abuse','fraud','virus'))) returning delivery),
 blocked as (insert into suppressed(email,reason) select recipient,'Complaint reviewed' from decided join deliveries on id=delivery where $2='suppress' on conflict do nothing)
 select 1 from decided`,
    [id, action],
  );
  if (!row) throw Error();
}
