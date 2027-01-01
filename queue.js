import { checkRecipients, blocked, normalize } from "./disposable.js";
import { holding } from "./maintenance.js";
import { annotate } from "./complaints.js";
import { hash } from "./db.js";
import { config as bounceConfig, returnPath, receivers } from "./bounce.js";
import { classify, selectRoute } from "./routing.js";
import {
  providerFor,
  recordRoute,
  routingTransaction,
} from "./routing-store.js";
import { retryDelay, retryPolicy } from "./retry.js";
import { enforceLimits } from "./limits.js";
import { render, scheduled } from "./templates.js";
import {
  q,
  one,
  find,
  pool,
  random,
  origin,
  list,
  get,
  suppress,
} from "./db.js";
import { mx } from "./dns.js";
import { health } from "./health.js";
import { parse } from "node-html-parser";
import nodemailer from "nodemailer";
import https from "node:https";
import { sign } from "node:crypto";
export function email(s) {
  if (
    typeof s !== "string" ||
    !/^[-a-z0-9_+.%=]{1,64}@[^@]+$/i.test(s) ||
    s.includes("..") ||
    s.startsWith(".") ||
    s.includes(".@")
  )
    throw Error();
  const [local, host] = s.split("@");
  return local.toLowerCase() + "@" + normalize(host);
}
const addresses = (a) =>
  [a || []].flat().map((x) => ({
    address: email(x.address),
    name: String(x.display_name || x.name || ""),
  }));
export async function prepare(m, owner, envelope, submissionExit) {
  let sender = email(m.from.address),
    to = addresses(m.to),
    cc = addresses(m.cc),
    bcc = addresses(m.bcc);
  if (
    !(await find("Identities", sender)) ||
    !(await find("Domains", sender.split("@")[1]))
  )
    throw Error();
  let recipients = [
    ...new Set(
      envelope
        ? envelope.map(email)
        : [...to, ...cc, ...bcc].map((x) => x.address),
    ),
  ];
  if (
    !recipients.length ||
    recipients.length > 100 ||
    (!envelope && !to.length)
  )
    throw Error();
  await checkRecipients(
    envelope ||
      [m.to, m.cc, m.bcc]
        .flat()
        .filter(Boolean)
        .map((x) => x.address),
    sender,
    envelope ? "smtp" : "api",
    submissionExit,
  );
  let ref = m.reference_id ?? random(12);
  if (!/^[0-9a-f]{24}$/i.test(ref)) throw Error();
  let due = scheduled(m.scheduled_at);
  if (m.template_id) {
    let template = await find("Templates", String(m.template_id));
    if (!template) throw Error();
    m = { ...m, html: template.html, subject: m.subject || template.subject };
  }
  let subject = render(m.subject, m.template_data),
    html = render(m.html, m.template_data, true),
    text = render(m.plain, m.template_data) ?? (html && parse(html).text);
  if (!subject || subject.length > 255 || !(html || text)) throw Error();
  let headers = {};
  for (let [key, value] of Object.entries(m.headers || {})) {
    if (
      !/^(x-[a-z0-9-]+|list-(unsubscribe(-post)?|id|help))$/i.test(key) ||
      /^x-(report-abuse|abuse-contact)$/i.test(key) ||
      typeof value !== "string" ||
      /[\r\n]/.test(value)
    )
      throw Error();
    headers[key] = value;
  }
  let attachments = (m.attachments || []).map((a) => {
    if (
      typeof a.content !== "string" ||
      typeof a.file_name !== "string" ||
      /[\r\n]/.test(a.file_name) ||
      (a.content_type != null &&
        (typeof a.content_type !== "string" ||
          /[\r\n]/.test(a.content_type))) ||
      (a.content_id != null &&
        (typeof a.content_id !== "string" || /[\r\n]/.test(a.content_id))) ||
      !/^[\w+/]*={0,2}$/.test(a.content)
    )
      throw Error();
    return {
      filename: a.file_name,
      content: a.content,
      encoding: "base64",
      contentType: a.content_type,
      cid: a.inline ? a.content_id || a.file_name : undefined,
    };
  });
  let body = {
    subject,
    html,
    text,
    headers,
    from: addresses(m.from)[0],
    to,
    cc,
    replyTo: addresses(m.reply_to),
    attachments,
    messageId: "<" + ref + "@" + sender.split("@")[1] + ">",
    tracking:
      (m.tracking ??
        (await find("Domains", sender.split("@")[1])).interaction_tracking) ===
      true,
    tags: m.tags,
  };
  if (Buffer.byteLength(JSON.stringify(body)) > 24e6)
    throw Object.assign(Error(), { status: 413 });
  for (let name of new Set(recipients.map((x) => x.split("@")[1])))
    await mx(name).catch((error) => {
      if (
        [
          "NXDOMAIN",
          "Missing or null MX",
          "Forbidden address",
          "Invalid domain",
        ].includes(error.message)
      )
        throw error;
      throw Object.assign(Error(), { status: 503 });
    });
  return { ref, sender, owner, body, recipients, due, submissionExit };
}
export async function enqueue(batch) {
  if (holding()) throw Object.assign(Error(), { status: 503 });
  for (const job of batch)
    await checkRecipients(
      job.recipients,
      job.sender,
      job.resentFrom ? "resend" : "queue",
      job.submissionExit,
    );
  let db = await pool.connect();
  try {
    await db.query("begin");
    await enforceLimits(db, batch);
    if (batch.some((j) => j.resentFrom)) {
      await db.query("select pg_advisory_xact_lock(72084)");
      let {
        rows: [{ total }],
      } = await db.query(
        "select count(*)::int total from messages where resent_from is not null and created>now()-interval '24 hours'",
      );
      if (total >= 1000) throw Object.assign(Error(), { status: 429 });
      for (let job of batch.filter((j) => j.resentFrom)) {
        let { rows } = await db.query(
          "select state from deliveries where ref=$1 for update",
          [job.resentFrom],
        );
        if (!rows.length || rows.some((r) => r.state !== "delivered"))
          throw Object.assign(Error(), { status: 422 });
        if (
          (
            await db.query("select 1 from messages where resent_from=$1", [
              job.resentFrom,
            ])
          ).rowCount
        )
          throw Object.assign(Error(), { status: 409 });
      }
    }
    for (let {
      ref,
      sender,
      owner,
      body,
      recipients,
      due,
      resentFrom,
      submissionExit,
    } of batch) {
      await db.query(
        "insert into messages(ref,owner,sender,subject,body,resent_from,submission_exit) values($1,$2,$3,$4,$5,$6,$7)",
        [ref, owner, sender, body.subject, body, resentFrom, submissionExit],
      );
      for (let rcpt of recipients)
        await db.query(
          "insert into deliveries(id,ref,recipient,due,state) values($1,$2,$3,$4,case when exists(select from suppressed where email=$3) then 'suppressed' else 'queued' end)",
          [random(), ref, rcpt, due],
        );
    }
    await db.query("commit");
  } catch (e) {
    await db.query("rollback");
    throw e;
  } finally {
    db.release();
  }
}
function request(node, path, body, headers, control = false) {
  return new Promise((resolve, reject) => {
    let req = https.request(
      {
        host: node.detail.ip,
        port: node.port || 443,
        servername: node.name,
        headers: { host: node.name, ...headers },
        path,
        method: body ? "POST" : "GET",
        signal: AbortSignal.timeout(body && !control ? 1200000 : 7000),
      },
      (res) => {
        let text = "";
        res.on("data", (c) => {
          text += c;
          if (text.length > 32768) req.destroy(Error());
        });
        res
          .on("error", reject)
          .on("end", () =>
            res.statusCode === 200 ? resolve(text) : reject(Error()),
          );
      },
    );
    req.on("error", reject).end(body);
  });
}
export async function dispatch(node, job) {
  let nonce = await request(node, "/challenge");
  if (!/^[a-f0-9]{64}$/.test(nonce)) throw Error();
  let payload = JSON.stringify(job);
  let sig = sign(
    null,
    Buffer.from(node.name + nonce + payload),
    (await get("pair")).private,
  ).toString("base64");
  return JSON.parse(
    await request(
      node,
      "/dispatch",
      payload,
      {
        "x-nonce": nonce,
        "x-signature": sig,
      },
      !job.raw,
    ),
  );
}
export async function compose(row, dkim, report) {
  let body = { ...row.body },
    links = [];
  if (body.tracking && body.html) {
    let doc = parse(body.html);
    for (let a of doc.querySelectorAll("a")) {
      let url = a.getAttribute("href");
      if (/^https?:\/\//i.test(url) && URL.canParse(url)) {
        links.push(new URL(url).href);
        a.setAttribute(
          "href",
          origin + "/c/" + row.id + "/" + (links.length - 1),
        );
      }
    }
    body.html =
      doc.toString() +
      '<img width="1" height="1" src="' +
      origin +
      "/o/" +
      row.id +
      '">';
  }
  if (report) {
    annotate(body, report.token, report.contact, dkim.domainName);
    dkim = {
      ...dkim,
      headerFieldNames:
        "From:Sender:Reply-To:Subject:Date:Message-ID:To:Cc:MIME-Version:Content-Type:Content-Transfer-Encoding:Content-ID:Content-Description:Resent-Date:Resent-From:Resent-Sender:Resent-To:Resent-Cc:Resent-Message-ID:In-Reply-To:References:List-Id:List-Help:List-Unsubscribe:List-Unsubscribe-Post:List-Subscribe:List-Post:List-Owner:List-Archive:OTP-Token:X-Report-Abuse:X-Abuse-Contact:CFBL-Address:CFBL-Feedback-ID",
    };
  }
  let { message } = await nodemailer
    .createTransport({
      streamTransport: true,
      buffer: true,
      newline: "windows",
      disableFileAccess: true,
      disableUrlAccess: true,
      dkim,
    })
    .sendMail(body);
  return { raw: message.toString("base64"), links };
}
export async function outcome(id, result, node, route) {
  let { state, code, status, stage, response } = result;
  response = typeof response === "string" ? response.slice(0, 4096) : undefined;
  if (!["accepted", "deferred", "failed", "blocked", "unknown"].includes(state))
    state = "unknown";
  const classification = classify({ ...result, state, response });
  if (
    ["reputation", "network"].includes(classification) &&
    (state === "blocked" || state === "deferred") &&
    ((code >= 400 && code < 500) || classification === "network")
  )
    state = "deferred";
  const event = {
    state,
    code,
    status,
    stage,
    response,
    classification,
    node,
    provider: route?.provider,
    reason: route?.reason,
    time: new Date(),
  };
  const policy = retryPolicy();
  const row = await routingTransaction(async (db) => {
    const {
      rows: [row],
    } = await db.query(
      `update deliveries set state=case when $2='deferred' and attempts>=$4 then 'expired' else $2 end,
      due=case when $2='deferred' and attempts<$4 then now()+interval '1 minute'*least($5::float8*power(2,attempts-1),$6::float8) else due end,
      reroutes=reroutes+case when events->-1->>'node'<>$7 then 1 else 0 end,
      events=events||$3::jsonb where id=$1 and state='sending' returning recipient`,
      [
        id,
        state,
        JSON.stringify([event]),
        policy.attempts,
        policy.floor,
        policy.ceiling,
        node,
      ],
    );
    if (row && route)
      await recordRoute(
        db,
        row.recipient.split("@")[1],
        node,
        classification,
        response || result.network || status,
      );
    return row;
  });
  if (
    row &&
    state === "failed" &&
    status === "5.1.1" &&
    ["RCPT TO", "DATA"].includes(stage)
  )
    await suppress(row.recipient, status);
}
export async function tick({
  inspect = health,
  send = dispatch,
  resolve = mx,
} = {}) {
  if (holding()) return;
  await q(
    "update deliveries set state='unknown' where state='sending' and due<now()-interval '25 minutes'",
  );
  let row = await one(
    `select * from deliveries join messages using(ref) where state in ('queued','deferred') and due<=now() and (next_check is null or next_check<=now()) order by due limit 1`,
  );
  if (!row) return;
  // Scheduled deliveries and retries may predate the latest list.
  if (blocked(row.recipient))
    return q(
      "update deliveries set state='disposable_domain',waiting_for=null,next_check=null where id=$1 and state in ('queued','deferred')",
      [row.id],
    );
  if (await one("select 1 from suppressed where email=$1", [row.recipient]))
    return q(
      "update deliveries set state='suppressed' where id=$1 and state in ('queued','deferred')",
      [row.id],
    );
  // Move blocked work behind other due recipients without recording an SMTP attempt.
  async function hold(reason) {
    await q(
      "update deliveries set next_check=now()+interval '5 minutes',waiting_for=$2 where id=$1 and state in ('queued','deferred')",
      [row.id, reason],
    );
  }
  let sender = row.sender.split("@")[1],
    keys = await find("Domains", sender),
    nodes = (await list("Exit Nodes")).filter(
      (n) =>
        n.detail.paused === false && n.detail.verified && n.detail.authorized,
    );
  if (!keys || !nodes.length || !(await find("Identities", row.sender)))
    return hold(nodes.length ? "Sender identity" : "Enabled exit");
  const recipientDomain = row.recipient.split("@")[1];
  let routes;
  try {
    routes = await resolve(recipientDomain);
  } catch {
    return hold("Recipient MX");
  }
  const routing = await providerFor(recipientDomain, routes);
  const eligible = [];
  for (const candidate of nodes)
    if ((await inspect(sender, candidate)).every((record) => record.ok))
      eligible.push(candidate);
  if (!eligible.length) return hold("Authentication DNS");
  const choice = selectRoute(eligible, routing.states, routing.turn);
  if (!choice.node || row.waiting_for?.startsWith("Provider ")) {
    const policy = retryPolicy();
    const horizon = Array.from({ length: policy.attempts - 1 }, (_, i) =>
      retryDelay(i + 1, policy),
    ).reduce((sum, delay) => sum + delay, policy.floor);
    if (
      row.routing_started &&
      Date.now() >= +row.routing_started + horizon * 60000
    )
      return q(
        "update deliveries set state='expired',waiting_for=null,next_check=null where id=$1 and state in ('queued','deferred')",
        [row.id],
      );
    if (!choice.node)
      return q(
        `update deliveries set routing_started=coalesce(routing_started,now()),state='deferred',
         next_check=least(coalesce(routing_started,now())+interval '1 minute'*$3::int,
           greatest(now()+interval '1 minute'*$4::int,coalesce($5::timestamptz,now()))),
         waiting_for=$2 where id=$1 and state in ('queued','deferred') and due<=now()`,
        [row.id, choice.waiting, horizon, policy.floor, choice.until],
      );
  }
  const { node, reason } = choice;
  const report = { token: random(24) };
  let mailbox = (await get("Mailbox"))?.address;
  const cfg = bounceConfig();
  let path;
  if (cfg) {
    const targets = await receivers(cfg);
    if (!targets.length) return hold("Bounce receiver");
    let abuse = true;
    for (const receiver of targets) {
      const response = await dispatch(receiver, { bounceReady: true }).catch(
        () => null,
      );
      if (!response?.ready) return hold("Bounce receiver");
      abuse &&= response.abuse === true;
    }
    path = returnPath(sender, cfg);
    if (abuse) report.contact = "abuse@" + path.address.split("@")[1];
  }
  let { raw, links } = await compose(
    row,
    {
      domainName: sender,
      keySelector: "mt",
      privateKey: keys.private,
    },
    report,
  );
  if (blocked(row.recipient)) return;
  if (
    !(await one(
      `update deliveries set state='sending',routing_started=coalesce(routing_started,now()),next_check=null,waiting_for=null,due=now(),attempts=attempts+1,links=$2,bounce_hash=$5,complaint_hash=$6 where id=$1 and state in ('queued','deferred') and due<=now() and exists(select 1 from resources where kind='Exit Nodes' and name=$3 and detail->>'ip'=$4 and detail->>'paused'='false' and detail->>'verified'='true' and detail->>'authorized'='true') and not exists(select 1 from suppressed where email=recipient) returning id`,
      [
        row.id,
        JSON.stringify(links),
        node.name,
        node.detail.ip,
        path?.digest || null,
        hash(report.token),
      ],
    ))
  )
    return;
  let result = await send(node, {
    raw,
    attempt: row.attempts + 1,
    from: path
      ? path.address
      : mailbox
        ? mailbox.replace("@", "+" + row.id.slice(0, 24) + "@")
        : row.sender,
    to: row.recipient,
  }).catch(() => ({ state: "unknown" }));
  await outcome(row.id, result, node.name, {
    provider: routing.provider,
    reason,
  });
}
