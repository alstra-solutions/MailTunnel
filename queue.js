import { detectedNetwork } from "./routing-network.js";
import { fallbackName, sendRelay } from "./routing-relay.js";
import { checkRecipients, blocked, normalize } from "./disposable.js";
import { customHeaders, outgoingHeaders } from "./headers.js";
import { domainVerified } from "./senders.js";
import { Refusal } from "./refusal.js";
import { holding } from "./maintenance.js";
import { annotate, reportLink } from "./complaints.js";
import { hash } from "./db.js";
import { config as bounceConfig, returnPath, receivers } from "./bounce.js";
import { classify, retryTransition, selectRoute } from "./routing.js";
import {
  providerFor,
  recordRoute,
  routingTransaction,
  routeStates,
  reserveProbe,
  pausedCustomer,
} from "./routing-store.js";
import {
  alertHeld,
  checkExit,
  skippedExits,
  waiting as blocklistWait,
} from "./blocklist.js";
import { retryPolicy, routingMaxAge, routingRetryAt } from "./retry.js";
import { enforceLimits } from "./limits.js";
import { render, scheduled } from "./templates.js";
import { q, one, find, pool, random, origin, list, get } from "./db.js";
import { mx } from "./dns.js";
import { health } from "./health.js";
import { parse } from "node-html-parser";
import nodemailer from "nodemailer";
import https from "node:https";
import { sign } from "node:crypto";
export function email(s) {
  if (
    typeof s !== "string" ||
    !/^[-a-z0-9!#$&'*\/?^`{|}~_+.%=]{1,64}@[^@]+$/i.test(s) ||
    s.includes("..") ||
    s.startsWith(".") ||
    s.includes(".@")
  )
    throw new Refusal(553, "5.1.3 Invalid email address: " + s);
  const [local, host] = s.split("@");
  try {
    return local.toLowerCase() + "@" + normalize(host);
  } catch {
    throw new Refusal(553, "5.1.3 Invalid domain in email address: " + s);
  }
}
// Text alternative for HTML-only mail, without style sheets or the page title.
export function plainText(html) {
  const document = parse(html);
  for (const node of document.querySelectorAll("head,style,script,title"))
    node.remove();
  return document.structuredText.trim();
}
const malformed = (reason) => new Refusal(554, "5.6.0 " + reason);
const addresses = (a, field) =>
  [a || []].flat().map((x) => {
    try {
      return {
        address: email(x.address),
        name: String(x.display_name || x.name || ""),
      };
    } catch {
      throw malformed(
        field + " contains an invalid address: " + (x?.address || "(empty)"),
      );
    }
  });
export async function prepare(m, owner, envelope, submissionExit) {
  let sender = email(m.from.address),
    to = addresses(m.to, "To"),
    cc = addresses(m.cc, "Cc"),
    bcc = addresses(m.bcc, "Bcc");
  const senderHost = sender.split("@")[1];
  const senderDomain = await find("Domains", senderHost);
  if (!senderDomain)
    throw new Refusal(
      550,
      `5.7.1 Sender domain ${senderHost} is not added in MailTunnel. Add it under Domains or change the From address`,
    );
  if ((await domainVerified(senderHost, senderDomain)) === false)
    throw new Refusal(
      550,
      `5.7.1 Sender domain ${senderHost} is added but not verified. Publish its DKIM record shown under DNS Health`,
    );
  let recipients = [
    ...new Set(
      envelope
        ? envelope.map(email)
        : [...to, ...cc, ...bcc].map((x) => x.address),
    ),
  ];
  if (!recipients.length || (!envelope && !to.length))
    throw new Refusal(554, "5.5.1 Message has no recipient");
  if (recipients.length > 100)
    throw new Refusal(
      550,
      `5.5.3 Message has ${recipients.length} recipients. The limit is 100`,
    );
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
  if (!/^[0-9a-f]{24}$/i.test(ref)) throw malformed("Invalid reference ID");
  let due = scheduled(m.scheduled_at);
  if (m.template_id) {
    let template = await find("Templates", String(m.template_id));
    if (!template) throw Error();
    m = { ...m, html: template.html, subject: m.subject || template.subject };
  }
  let subject = render(m.subject, m.template_data),
    html = render(m.html, m.template_data, true),
    text = render(m.plain, m.template_data) ?? (html && plainText(html));
  // The API requires these. Over SMTP a message without them is still valid mail.
  if (!envelope) {
    if (!subject) throw malformed("Message has no subject");
    if (subject.length > 255)
      throw malformed("Subject is longer than 255 characters");
    if (!(html || text)) throw malformed("Message has no text or HTML body");
  }
  const headers = customHeaders(m.headers, m.template_data);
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
      throw malformed("An attachment has an invalid name, type or encoding");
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
    rawHeaders: m.rawHeaders,
    from: addresses(m.from, "From")[0],
    to,
    cc,
    replyTo: addresses(m.reply_to, "Reply-To"),
    attachments,
    messageId: "<" + ref + "@" + sender.split("@")[1] + ">",
    tracking:
      (m.tracking ?? senderDomain.interaction_tracking) === true,
    tags: m.tags,
  };
  if (Buffer.byteLength(JSON.stringify(body)) > 24e6)
    throw Object.assign(Error(), { status: 413 });
  for (let name of new Set(recipients.map((x) => x.split("@")[1])))
    await mx(name).catch((error) => {
      const reason = {
        NXDOMAIN: "does not exist",
        "Missing or null MX": "does not accept email (no MX record)",
        "Forbidden address": "has no public mail server",
        "Invalid domain": "is invalid",
      }[error.message];
      if (reason)
        throw new Refusal(550, `5.1.2 Recipient domain ${name} ${reason}`);
      // A lookup outage is not the sender's problem. The queue holds the message
      // and looks the domain up again before delivery.
    });
  return { ref, sender, owner, body, recipients, due, submissionExit };
}
export async function enqueue(batch) {
  if (holding())
    throw new Refusal(451, "4.3.2 Maintenance in progress. Try again later", {
      status: 503,
    });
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
    await db.query("select pg_advisory_xact_lock(72086)");
    const customers = batch.map(
      (job) => job.routingCustomer || routingCustomerId(job.owner, job.sender),
    );
    if (
      (
        await db.query(
          "select from routing_customers where customer=any($1) and paused is not null",
          [customers],
        )
      ).rowCount
    )
      throw new Refusal(
        451,
        "4.7.1 Sending is paused for this credential. Review it under Routing in MailTunnel",
        { status: 503 },
      );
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
      routingCustomer,
    } of batch) {
      await db.query(
        "insert into messages(ref,owner,sender,subject,body,resent_from,submission_exit,routing_customer) values($1,$2,$3,$4,$5,$6,$7,$8)",
        [
          ref,
          owner,
          sender,
          body.subject,
          body,
          resentFrom,
          submissionExit,
          routingCustomer || routingCustomerId(owner, sender),
        ],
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
    annotate(
      body,
      report.token,
      report.contact,
      dkim.domainName,
      report.link,
    );
    dkim = {
      ...dkim,
      headerFieldNames:
        "From:Sender:Reply-To:Subject:Date:Message-ID:To:Cc:MIME-Version:Content-Type:Content-Transfer-Encoding:Content-ID:Content-Description:Resent-Date:Resent-From:Resent-Sender:Resent-To:Resent-Cc:Resent-Message-ID:In-Reply-To:References:List-Id:List-Help:List-Unsubscribe:List-Unsubscribe-Post:List-Subscribe:List-Post:List-Owner:List-Archive:OTP-Token:Feedback-ID:X-Report-Abuse:X-Abuse-Contact:CFBL-Address:CFBL-Feedback-ID",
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
    .sendMail({
      ...body,
      headers: outgoingHeaders(body),
      rawHeaders: undefined,
      // The result is only a composed message. The exit sets the real envelope,
      // and a passed-through To field need not name a deliverable address.
      ...(body.rawHeaders && {
        envelope: { from: body.from.address, to: body.from.address },
      }),
      // An empty list would replace the field passed through from the client.
      ...Object.fromEntries(
        ["to", "cc", "replyTo"]
          .filter((field) => !body[field]?.length)
          .map((field) => [field, undefined]),
      ),
    });
  return { raw: message.toString("base64"), links };
}
const routingCustomerId = (owner, sender) =>
  owner?.startsWith("smtp:")
    ? owner
    : "credential:" + hash(owner || sender).slice(0, 16);

export async function outcome(id, result, node, route = {}) {
  const { code, status, stage } = result;
  const response =
    typeof result.response === "string"
      ? result.response.replaceAll("\0", "").slice(0, 4096).toWellFormed()
      : undefined;
  const classification = classify({ ...result, response });
  const text = (value) =>
    typeof value === "string" ? value.slice(0, 255) : undefined;
  await routingTransaction(async (db) => {
    const {
      rows: [row],
    } = await db.query(
      `select d.*,m.sender,m.owner,m.routing_customer
      from deliveries d join messages m using(ref) where d.id=$1 and d.state='sending' for update of d`,
      [id],
    );
    if (!row) return;
    const domain = row.recipient.split("@")[1];
    const customer =
      row.routing_customer || routingCustomerId(row.owner, row.sender);
    if (!row.routing_customer)
      await db.query(
        "update messages set routing_customer=$2 where ref=$1 and routing_customer is null",
        [row.ref, customer],
      );
    const change = retryTransition(row, classification, node, route.network);
    if (route.relay && change.alternate)
      change.state = code >= 500 ? "failed" : "deferred";
    if (route.relay && change.state === "deferred") {
      change.pin = fallbackName;
      change.pinReason = change.pinReason || "Fallback retry";
    }
    const now = Date.now();
    const start = +(row.routing_started || row.due || now);
    const expires = start + routingMaxAge();
    const retryAt =
      change.alternate && !route.relay
        ? now
        : routingRetryAt(start, now, row.attempts, change.long);
    const state =
      change.state === "deferred" &&
      (now >= expires || row.attempts >= retryPolicy().attempts)
        ? "expired"
        : change.state;
    const event = {
      state,
      code,
      status,
      stage,
      response: response || result.network,
      mx_host: text(result.host),
      mx_address: text(result.address),
      classification,
      node,
      network: route.network,
      provider: route.provider,
      reason: route.reason,
      domain,
      customer,
      sender: row.sender,
      time: new Date(now),
    };
    const paused = await recordRoute(db, {
      domain,
      exit: node,
      network: route.network,
      classification,
      response: response || result.network || status,
      customer,
      sender: row.sender,
      relay: route.relay,
      ref: row.ref,
    });
    await db.query(
      `update deliveries set state=$2,due=case when $2='deferred' then $3 else due end,
       routing_started=coalesce(routing_started,$4),pinned_exit=$5,pin_reason=$6,
       tried_exits=coalesce($7,tried_exits),tried_networks=coalesce($8,tried_networks),
       unclear_retry_used=unclear_retry_used or $9,events=events||$10::jsonb,
       reroutes=reroutes+case when events->-1->>'node'<>$11 then 1 else 0 end,
       waiting_for=case when $12 and $2='deferred' then 'Credential paused' end,
       next_check=case when $12 and $2='deferred' then now()+interval '5 minutes' end,
       pinned_ip=$13,sending_exit=null,sending_ip=null where id=$1`,
      [
        id,
        state,
        new Date(Math.min(expires, retryAt)),
        new Date(start),
        change.pin || null,
        change.pinReason || null,
        change.tried,
        change.networks,
        !!change.unclear,
        JSON.stringify([event]),
        node,
        paused,
        change.pin ? row.pinned_ip || route.pinIdentity : null,
      ],
    );
    if (
      classification === "UNKNOWN_USER" &&
      state === "failed" &&
      ["RCPT TO", "DATA", "DATA END"].includes(stage)
    )
      await db.query(
        "insert into suppressed(email,reason) values($1,$2) on conflict do nothing",
        [row.recipient, status || "Unknown user"],
      );
  });
  return classification;
}

export async function tick({
  inspect = health,
  send = dispatch,
  resolve = mx,
  network = detectedNetwork,
  relaySend = sendRelay,
  blocklist,
} = {}) {
  if (holding()) return;
  await q(
    `update deliveries set
    state=case when sending_exit is null then 'unknown' else 'deferred' end,
    due=case when sending_exit is null then due else least(now()+interval '4 hours',routing_started+interval '1 millisecond'*$1::float8) end,
    pinned_exit=sending_exit,pinned_ip=sending_ip,pin_reason=case when sending_exit is not null then 'LOST_AFTER_DATA' end,
    events=case when sending_exit is null then events else events||jsonb_build_array(jsonb_build_object(
      'node',sending_exit,'classification','LOST_AFTER_DATA','reason','Controller lost delivery result','time',now())) end,
    sending_exit=null,sending_ip=null where state='sending' and due<now()-interval '25 minutes'`,
    [routingMaxAge()],
  );
  const row = await one(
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
  const customer =
    row.routing_customer || routingCustomerId(row.owner, row.sender);
  const now = Date.now();
  const start = +(row.routing_started || now);
  const expires = start + routingMaxAge();
  if (now >= expires || row.attempts >= retryPolicy().attempts)
    return q(
      "update deliveries set state='expired',waiting_for=null,next_check=null where id=$1 and state in ('queued','deferred')",
      [row.id],
    );

  async function hold(reason, until) {
    const paused = reason === "Credential paused";
    const next = Math.max(
      routingRetryAt(start, now, (row.routing_waits || 0) + 1),
      +(until || 0),
    );
    await q(
      `update deliveries set next_check=$2,waiting_for=$3,routing_waits=routing_waits+case when $4 then 0 else 1 end,
       routing_started=case when $4 then routing_started else coalesce(routing_started,$5) end
       where id=$1 and state in ('queued','deferred')`,
      [
        row.id,
        new Date(paused ? now + 300000 : Math.min(expires, next)),
        reason,
        paused,
        new Date(start),
      ],
    );
  }
  if (await pausedCustomer(customer)) return hold("Credential paused");

  const sender = row.sender.split("@")[1];
  const keys = await find("Domains", sender);
  if (!keys) return hold("Sender domain");
  const nodes = (await list("Exit Nodes")).filter(
    (n) =>
      n.detail.paused === false && n.detail.verified && n.detail.authorized,
  );
  const skipped = await skippedExits(nodes, blocklist);
  const usable = nodes.filter(({ name }) => !skipped.has(name));
  // A pin only saves the recipient's server a repeat greeting or wait, except
  // after a lost reply, where another exit could deliver the message twice.
  if (
    skipped.has(row.pinned_exit) &&
    row.pin_reason !== "LOST_AFTER_DATA" &&
    usable.length
  ) {
    await q(
      "update deliveries set pinned_exit=null,pinned_ip=null,pin_reason=null where id=$1 and state in ('queued','deferred')",
      [row.id],
    );
    Object.assign(row, {
      pinned_exit: null,
      pinned_ip: null,
      pin_reason: null,
    });
  }
  const recipientDomain = row.recipient.split("@")[1];
  let routes;
  try {
    routes = await resolve(recipientDomain);
  } catch {
    return hold("Recipient MX");
  }
  const routing = await providerFor(recipientDomain, routes);
  const checked = await Promise.all(
    usable.map(async (node) => ({
      ...node,
      network: await network(node),
      healthy: (await inspect(sender, node)).every((record) => record.ok),
    })),
  );
  const eligible = checked.filter((node) => node.healthy);
  const states = await routeStates(routing, recipientDomain, eligible);
  const choice = selectRoute(eligible, states, routing.turn, now, row);
  const wantsRelay =
    choice.fallback ||
    row.pinned_exit === fallbackName ||
    (!usable.length && !row.pinned_exit);
  let relay = wantsRelay ? await get("RoutingFallback") : null;
  const relayIdentity =
    relay &&
    hash(JSON.stringify([relay.host, relay.port, relay.tls, relay.user]));
  if (
    row.pinned_exit === fallbackName &&
    row.pinned_ip &&
    row.pinned_ip !== relayIdentity
  )
    relay = null;
  if (!choice.node && !relay && nodes.length && !usable.length) {
    await hold(blocklistWait);
    return alertHeld();
  }
  if (!choice.node && !relay)
    return hold(
      wantsRelay
        ? "No untried network"
        : !row.pinned_exit && !eligible.length
          ? "Authentication DNS"
          : choice.waiting,
      choice.until,
    );
  const node = relay
    ? { name: fallbackName, detail: {}, network: null }
    : choice.node;
  const reason = relay ? "Fallback relay" : choice.reason;
  // Read for every attempt, so queued mail and retries follow the current setting.
  const report = { token: random(24), link: await reportLink() };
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
  const claimed = await routingTransaction(async (db) => {
    const { rowCount } = await db.query(
      `update deliveries set state='sending',sending_exit=$3,sending_ip=$12,routing_started=coalesce(routing_started,now()),
       next_check=null,waiting_for=null,due=now(),routing_waits=0,attempts=attempts+1,links=$2,bounce_hash=$5,complaint_hash=$6
       where id=$1 and state in ('queued','deferred') and due<=now() and
       ($7 or exists(select 1 from resources where kind='Exit Nodes' and name=$3 and detail->>'ip'=$4
        and detail->>'paused'='false' and detail->>'verified'='true' and detail->>'authorized'='true'))
       and ($7 or (
         not exists(select from routing_exits where provider=$9 and exit=$3 and
           (mode='exclude' or cooldown>now() or rate_until>now()))
         and not exists(select from exit_blocklists where exit=$3 and ip=$4 and listed and override is null)
         and not exists(select from routing_blocks where target in ('exit:'||$3,'network:'||$10)
           and greatest(cooldown,probe_after)>now() and
           (scope='global' or (scope='provider' and value=$9) or (scope='domain' and value=$11)))))
       and not exists(select from routing_customers where customer=$8 and paused is not null)
       and not exists(select 1 from suppressed where email=recipient) returning id`,
      [
        row.id,
        JSON.stringify(links),
        node.name,
        node.detail.ip,
        path?.digest || null,
        hash(report.token),
        !!relay,
        customer,
        routing.provider,
        node.network,
        recipientDomain,
        relay ? relayIdentity : node.detail.ip,
      ],
    );
    if (rowCount && !relay)
      await reserveProbe(db, node, recipientDomain, routing.provider);
    return rowCount;
  });
  if (!claimed) return;
  const deliver = relay
    ? (job) => relaySend(relay, job)
    : (job) => send(node, job);
  let result = await deliver({
    raw,
    attempt: row.attempts + 1,
    from: path
      ? path.address
      : mailbox
        ? mailbox.replace("@", "+" + row.id.slice(0, 24) + "@")
        : row.sender,
    to: row.recipient,
  }).catch(() => ({ state: "unknown" }));
  const classification = await outcome(row.id, result, node.name, {
    provider: routing.provider,
    reason,
    network: node.network,
    relay: !!relay,
    pinIdentity: relay ? relayIdentity : node.detail.ip,
  });
  if (!relay && ["IP_BLOCK", "NETWORK_BLOCK"].includes(classification))
    await checkExit(node, blocklist);
}
