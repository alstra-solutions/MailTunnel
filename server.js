import { setExitNetwork } from "./routing-network.js";
import { relaySettings } from "./routing-relay.js";
import { pausedCustomers, resumeCustomer, routingRows, routingStats, updateRoute } from "./routing-store.js";
import * as disposable from "./disposable.js";
import { probeWindow, windowStatus } from "./maintenance.js";
import { activate, activationReceipt } from "./activation.js";
import { publicReports, reportLink, reviewSQL, review } from "./complaints.js";
import { verified, sample } from "./tester.js";
import { zones } from "./health.js";
import {
  config as bounceConfig,
  reports,
  receivers,
  checkListener,
} from "./bounce.js";
import { newExit, verifyExit, provision, authorizeExit } from "./provision.js";
import { emptySPF, sharedValue } from "./spf.js";
import { retryPolicy, routingMaxAge, temporary } from "./retry.js";
import { inboundSchema } from "./inbound.js";
import { authorized, shared, sync, configured } from "./managed.js";
import { denial } from "./applications.js";
import { Refusal } from "./refusal.js";
import { publicController } from "./controller.js";
import { updateManager, controllerConfigured } from "./updates.js";
import express from "express";
import { rateLimit } from "express-rate-limit";
import { senderDomain } from "./resources.js";
import { parse } from "csv-parse/sync";
import { stringify } from "csv-stringify/sync";
import {
  q,
  one,
  random,
  list,
  hash,
  env,
  find,
  add,
  get,
  put,
  init,
  suppress,
  host,
  smtpHost,
} from "./db.js";
import { auth } from "./auth.js";
import { startMail } from "./certificates.js";
import {
  exitIntake,
  exitSubmissionRoute,
  submissionHealth,
} from "./exit-submission.js";
import { scan } from "./mail.js";
import { prepare, enqueue, tick, email, dispatch } from "./queue.js";
import { health, exitRecords, spfPreview } from "./health.js";
import { domain } from "./dns.js";
import {
  blocklistRecords,
  blocklistStatus,
  checkDue,
  checkExit,
  checkNow,
  setOverride,
} from "./blocklist.js";
import { checkAddress } from "./spamhaus.js";
import { hookSchema, notify } from "./hooks.js";
retryPolicy();
routingMaxAge();
await init();
await disposable.restore();

const manageUpdate = updateManager({ db: { find, one }, dispatch, env });
await q(hookSchema);
await q(inboundSchema);
if (env.PROVISION_PAUSED_EXIT) {
  try {
    const result = await provision(env.PROVISION_PAUSED_EXIT);
    console.info("Paused exit provisioning " + result);
  } catch {
    console.error("Paused exit provisioning refused");
  }
}
let receipt;
if (env.ACTIVATE_IDLE_EXIT && env.ACTIVATION_RECEIPT_KEY) {
  try {
    await activate(env.ACTIVATE_IDLE_EXIT);
  } catch {}
  try {
    receipt = await activationReceipt(
      env.ACTIVATE_IDLE_EXIT,
      env.ACTIVATION_RECEIPT_KEY,
    );
  } catch {}
}
const app = express(),
  base = "/api/v2/emails";
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.set({
    "Cache-Control": "no-store",
    "Content-Security-Policy":
      "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  });
  next();
});
app.get("/.well-known/mailtunnel-controller.pub", publicController);
let receiverCheck;
if (env.CHECK_PAUSED_RECEIVERS === "true" && bounceConfig()) {
  receiverCheck = { pending: true };
  (async () => {
    const nodes = await receivers(bounceConfig());
    if (
      !nodes.length ||
      !nodes.every(
        (n) => n.detail.paused === true && n.detail.authorized === true,
      )
    )
      throw Error();
    const results = await Promise.all(
      nodes.map((n) => checkListener(n, dispatch)),
    );
    receiverCheck = {
      signed: results.every((r) => r.signed),
      starttls:
        results.find((r) => r.starttls !== "verified")?.starttls || "verified",
    };
  })().catch(() => {
    receiverCheck = { unavailable: true };
  });
}
probeWindow(dispatch);
app.get("/health", async (req, res) => {
  await one("select 1");
  res.json({
    ok: true,
    receiverCheck,
    maintenance: windowStatus(),
    receipt,
    smtp: !!smtp?.implicit.listening,
    starttls: !!smtp?.starttls.server.listening,
    certificateExpires: smtp?.expires(),
  });
});
reports(app, dispatch);
publicReports(app);
const exitSubmission = exitIntake(() => smtp?.starttls);
exitSubmissionRoute(app, exitSubmission);
app.use(express.json({ limit: "26mb" }));
auth(app);
disposable.routes(app);
import { account } from "./account.js";
account(app);
function country(req) {
  const value = req.get("CF-IPCountry");
  return env.TRUSTED_PROXY === req.socket.remoteAddress &&
    /^[A-Z]{2}$/.test(value)
    ? value
    : null;
}
app.get("/o/:id", async (req, res) => {
  await q(
    "update deliveries set opened=now(),country=coalesce(country,$2) where id=$1",
    [req.params.id, country(req)],
  );
  res
    .type("gif")
    .send(
      Buffer.from("R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==", "base64"),
    );
});
app.get("/c/:id/:i", async (req, res) => {
  let hit = await one(
    "update deliveries set clicked=now(),country=coalesce(country,$2) where id=$1 returning links",
    [req.params.id, country(req)],
  );
  let url = hit?.links[Number(req.params.i)];
  if (!/^https?:\/\//i.test(url)) return res.sendStatus(404);
  res.redirect(url);
});
app.use(
  base,
  rateLimit({ limit: 300, windowMs: 60000 }),
  async (req, res, next) => {
    let key = hash(
      req.get("x-api-key") ||
        req.get("authorization")?.replace(/^Bearer /i, "") ||
        "",
    );
    let result = await one(
      "select id,name,detail from resources where kind in ('API Keys','Applications') and detail->>'hash'=$1",
      [key],
    );
    if (!result)
      return res
        .status(401)
        .json({ success: false, message: "Unauthorized", data: null });
    req.owner = result.detail.application ? "app:" + result.id : key;
    req.credential = result.detail;
    req.routingCustomer = "api:" + result.id + ":" + result.name;
    next();
  },
);
app.post([base, base + "/bulk", base + "/template"], async (req, res) => {
  let bulk = req.path.endsWith("/bulk"),
    jobs = [];
  let batch = bulk ? req.body.messages : [{}];
  if (!Array.isArray(batch) || !batch.length || batch.length > 500)
    throw Error();
  if (
    req.path.endsWith("/template") &&
    !(await find("Templates", String(req.body.template_id)))
  )
    throw Error();
  let bytes = 0;
  for (let item of batch) {
    let job = await prepare({ ...req.body, ...item }, req.owner);
    job.routingCustomer = req.routingCustomer;
    const denied = denial(
      req.credential,
      req.socket.remoteAddress,
      job.sender,
      job.recipients,
    );
    if (denied) throw new Refusal(550, "5.7.1 " + denied);
    if ((bytes += JSON.stringify(job.body).length) > 26e6) throw Error();
    jobs.push(job);
  }
  await enqueue(jobs);
  res.json({
    success: true,
    message: "Queued",
    data: bulk
      ? { reference_ids: jobs.map((j) => j.ref) }
      : { reference_id: jobs[0].ref },
  });
});
app.get(base + "/scheduled", async (req, res) => {
  let page = Math.max(1, Number(req.query.page || 1)),
    per_page = Math.min(100, Math.max(1, Number(req.query.per_page || 10)));
  let results = await q(
    `select ref reference_id,sender "from",subject,body->'headers' headers,body->'tags' tags,due scheduled_at,array_agg(recipient) recipients from messages join deliveries using(ref) where owner=$1 and state='queued' and due>now() and ($4::text is null or split_part(sender,'@',2)=$4) group by ref,sender,subject,body->'headers',body->'tags',due order by due limit $2 offset $3`,
    [req.owner, per_page, (page - 1) * per_page, req.query.domain],
  );
  let { total_count } = await one(
    "select count(distinct ref)::int total_count from messages join deliveries using(ref) where owner=$1 and state='queued' and due>now() and ($2::text is null or split_part(sender,'@',2)=$2)",
    [req.owner, req.query.domain],
  );
  res.json({
    success: true,
    message: "Scheduled messages",
    data: {
      page,
      per_page,
      total_count,
      total_pages: Math.ceil(total_count / per_page),
      results,
    },
  });
});
app.delete(base + "/scheduled/:ref", async (req, res) => {
  let rows = await q(
    "update deliveries set state='cancelled' from messages m where deliveries.ref=m.ref and m.owner=$1 and m.ref=$2 and state='queued' and due>now() returning recipient",
    [req.owner, req.params.ref],
  );
  res.status(rows.length ? 200 : 404).json({
    success: !!rows.length,
    message: rows.length
      ? "Scheduled email deleted"
      : "Scheduled email not found",
    data: null,
  });
});
app.get("/admin/tester", async (req, res) => res.json(await verified()));
app.post(
  "/admin/tester",
  rateLimit({ windowMs: 60000, limit: 5 }),
  async (req, res) => {
    const { sender } = req.body;
    if (!(await verified()).includes(sender)) throw Error();
    const { id, message } = sample(sender);
    const job = await prepare(message, "admin-tester");
    await enqueue([job]);
    res.json({
      id,
      ref: job.ref,
      ...(await one("select state from deliveries where ref=$1", [job.ref])),
    });
  },
);
app.post("/admin/review", async (req, res) => {
  await review(req.body);
  res.json({});
});
let activity = `select ref,sender,subject,recipient,state,attempts,created,due,opened,clicked,events,waiting_for,next_check,submission_exit from deliveries join messages using(ref)
 union all select null,sender,null,recipient,'disposable_domain',0,created,null,null,null,jsonb_build_array(jsonb_build_object('reason','disposable_domain','channel',channel)),null,null,submission_exit from disposable_rejections
 union all select null,sender,null,recipient,case when code<500 then 'refused_temporarily' else 'refused' end,0,created,null,null,null,jsonb_build_array(jsonb_build_object('reason',reason,'status',code::text,'customer','smtp:'||credential,'channel','smtp')),null,null,submission_exit from submission_refusals order by created desc`;
app.get("/admin/data", async (req, res) => {
  let mailbox = await get("Mailbox");
  const relay = await get("RoutingFallback");
  const submission = Object.fromEntries(await Promise.all(
    (await list("Exit Nodes")).filter((node) => node.detail.submission).map(
      async (node) => [node.name, {
        ...await submissionHealth(node),
        limited: exitSubmission.status(node.name),
      }],
    ),
  ));
  res.json({
    submission,
    blocklist: await blocklistStatus(),
    routingStats: await routingStats(),
    pausedRoutingCustomers: await pausedCustomers(),
    routingFallback: relay && { host: relay.host, port: relay.port, tls: relay.tls, user: relay.user },
    disposable: {
      ...disposable.details(),
      ...(await one(
        "select (select count(*) from disposable_rejections)+(select count(*) from deliveries where state='disposable_domain') as rejected",
      )),
    },
    complaintStats: await one(
      "select count(*)::int total,count(*) filter(where resolution='pending')::int pending,count(distinct delivery)::int correlated,count(*) filter(where resolution='suppress')::int blocked from complaints",
    ),
    complaints: await q(
      reviewSQL
        .replace("select c.id", "select c.note,c.id")
        .replace(
          "order by received",
          "order by (resolution='pending') desc, received",
        ) + " limit 100",
    ),
    resources: await q(
      "select kind,name,detail-'hash'-'private'-'secret'-'smtpHash'-'callback_url' detail from resources order by name",
    ),
    stats: await q(
      "select state,count(*)::int total,count(opened)::int opened,count(clicked)::int clicked from deliveries group by state",
    ),
    activity: await q(activity + " limit 100"),
    suppressed: await q(
      "select * from suppressed order by created desc limit 100",
    ),
    controller: (await get("pair")).public,
    updateReady: controllerConfigured(env),
    shared,
    sharedPolicy: sharedValue(await authorized()),
    emptySPF,
    reportLink: await reportLink(),
    managedReady: configured(),
    managedEnabled: !!(await get("managedSPF")),
    bounce: bounceConfig(),
    mailbox: mailbox?.address,
    host,
    smtpHost,
    publicControllerSmtp: env.PUBLIC_CONTROLLER_SMTP !== "false",
    geo:
      env.TRUSTED_PROXY === req.socket.remoteAddress
        ? req.get("CF-IPCountry")
        : null,
  });
});
app.get("/admin/dns", async (req, res) => {
  const records = [...(await health()), ...(await blocklistRecords())];
  for (const node of await list("Exit Nodes")) {
    if (!node.detail.submission) continue;
    const result = await submissionHealth(node);
    records.push({
      scope: "Exit SMTP submission",
      name: node.name,
      type: "TLS",
      ok: result.status === "Ready",
      value: "DNS-only A to " + node.detail.ip +
        ". Allow inbound TCP 465 (implicit TLS), 587 and 2525 (STARTTLS) on the VPS and provider firewall.",
      actual: result.ports.map(String),
    });
  }
  const cfg = bounceConfig();
  if (cfg)
    for (const receiver of await receivers(cfg)) {
      const probe = await checkListener(receiver, dispatch);
      const ok = probe.signed && probe.starttls === "verified";
      records.push({
        scope: "Signed listener check",
        name: receiver.name,
        type: "STARTTLS",
        ok,
        value:
          "Signed readiness and a certificate-verified STARTTLS handshake from this controller. Check external ingress separately if outbound TCP 25 is filtered.",
        actual: [
          probe.signed ? "Signed listener ready" : "Listener unavailable",
          probe.starttls,
          probe.abuse
            ? "Abuse mailbox supported"
            : "Abuse mailbox unconfirmed · check receiver version",
        ],
      });
    }
  res.json(await zones(records));
});
app.get("/admin/routing", async (req, res) => res.json(await routingRows()));
app.post("/admin/routing", async (req, res) => {
  const { provider, exit, action, block } = req.body;
  if (
    typeof provider !== "string" ||
    typeof exit !== "string" ||
    !["auto", "pin", "exclude", "clear"].includes(action) ||
    (block != null && (!["domain","provider","global"].includes(block.scope) ||
      typeof block.value !== "string" || typeof block.target !== "string"))
  )
    return res.sendStatus(400);
  if (!(await updateRoute(provider, exit, action, block))) return res.sendStatus(404);
  res.json({});
});
app.post("/admin/blocklist", async (req, res) => {
  const { exit, action, confirm } = req.body;
  if (
    typeof exit !== "string" ||
    !["check", "override", "enforce"].includes(action) ||
    (action === "override" && confirm !== true)
  )
    return res.sendStatus(400);
  const done =
    action === "check"
      ? await checkNow(exit)
      : await setOverride(exit, action === "override");
  if (!done) return res.sendStatus(404);
  res.json({});
});
app.post("/admin/routing/resume", async (req, res) => {
  if (typeof req.body.customer !== "string") return res.sendStatus(400);
  await resumeCustomer(req.body.customer);
  res.json({});
});
app.post("/admin/routing/network", async (req, res) => {
  const { exit, network } = req.body;
  if (typeof exit !== "string" || typeof network !== "string" || network.length > 64)
    return res.sendStatus(400);
  if (!(await setExitNetwork(exit, network.trim())).length) return res.sendStatus(404);
  res.json({});
});
app.post("/admin/routing/fallback", async (req, res) => {
  if (req.body.remove === true) await q("delete from config where k='RoutingFallback'");
  else {
    const current = await get("RoutingFallback");
    const credentials = req.body.user && !req.body.password &&
      req.body.user === current?.user && req.body.host === current?.host &&
      Number(req.body.port) === current?.port && req.body.tls === current?.tls
      ? { password: current.password } : {};
    await put("RoutingFallback", relaySettings({ ...req.body, ...credentials }));
  }
  res.json({});
});
app.get("/admin/export/:kind", async (req, res) => {
  let rows =
    req.params.kind === "routing"
      ? await routingRows()
      : await q(
          req.params.kind === "complaints"
            ? reviewSQL
            : req.params.kind === "suppressed"
              ? "select * from suppressed"
              : activity,
        );
  res
    .attachment("export.csv")
    .send(stringify(rows, { header: true, escape_formulas: true }));
});
app.post("/admin/remove", async (req, res) => {
  let { kind, name } = req.body;
  if (kind === "Suppressions")
    await q("delete from suppressed where email=$1", [name]);
  else await q("delete from resources where kind=$1 and name=$2", [kind, name]);
  res.json({});
});
app.post("/admin/save", async (req, res) => {
  let { kind, name, ip } = req.body;
  let detail = {},
    secret;
  switch (kind) {
    case "Domains": {
      name = domain(name);
      detail = await senderDomain(name);
      break;
    }
    case "Identities":
      name = email(name);
      if (!(await find("Domains", name.split("@")[1]))) throw Error();
      break;
    case "SMTP":
    case "Account Keys":
    case "API Keys":
      secret = random();
      detail = { hash: hash(secret) };
      break;
    case "Exit Nodes":
      name = domain(name);
      detail = await newExit(name, ip);
      break;
    case "Templates":
      if (!/^\d+$/.test(name)) throw Error();
      detail = { subject: req.body.subject, html: req.body.html };
      break;
    case "Mailbox": {
      let { address, imap, user, password, smtp, smtpUser, smtpPassword } =
        req.body;
      if (email(address).split("@")[0].length > 39) throw Error();
      await put("Mailbox", {
        address: email(address),
        imap: domain(imap),
        user,
        password,
        smtp: smtp && domain(smtp),
        smtpUser,
        smtpPassword,
      });
      return res.json({});
    }
    case "Suppressions": {
      let rows = parse(req.body.csv, { skip_empty_lines: true, trim: true })
        .filter(([v]) => v !== "email")
        .map(([v]) => email(v));
      for (let address of rows) await suppress(address, "Manual");
      return res.json({});
    }
    case "SPF Flattening": {
      let preview = await spfPreview(domain(name), await authorized());
      return res.json({ secret: preview.value });
    }
    case "Manage SPF": {
      if (req.body.enable === true) {
        if (!configured() || !(await authorized()).length) throw Error();
        await sync();
        await put("managedSPF", true);
      } else await put("managedSPF", false);
      return res.json({});
    }
    case "Report link":
      if (typeof req.body.enable !== "boolean") throw Error();
      await put("ReportLink", req.body.enable);
      return res.json({});
    case "Spamhaus key": {
      const { key } = req.body;
      if (key === "") {
        await q("delete from config where k='SpamhausKey'");
        return res.json({ secret: "Key removed" });
      }
      if (typeof key !== "string" || !/^[a-z0-9]{26}$/i.test(key))
        return res.json({ secret: "Not saved. A Spamhaus key has 26 letters and digits." });
      // The documented test entry. Only a working key returns it.
      const { status } = await checkAddress("127.0.0.2", { key });
      if (status !== "listed")
        return res.json({ secret: "Not saved. Spamhaus did not accept the key, or did not answer." });
      await put("SpamhausKey", key);
      return res.json({ secret: "Saved. Later checks use this key." });
    }
    case "Exit submission": {
      if (typeof req.body.enable !== "boolean") throw Error();
      const changed = await one(
        "update resources set detail=jsonb_set(detail,'{submission}',to_jsonb($2::boolean)) where kind='Exit Nodes' and name=$1 and detail->>'verified'='true' returning name",
        [name, req.body.enable],
      );
      if (!changed) throw Error();
      return res.json({ secret: "Saved" });
    }
    case "Verify exit":
    case "Enable exit":
    case "Pause exit":
    case "Authorize SPF":
    case "Revoke SPF": {
      let detail = await find("Exit Nodes", name);
      if (!detail) throw Error();
      const previous = JSON.stringify(detail);
      let notice = "Saved";
      if (kind === "Pause exit") detail.paused = true;
      else if (kind === "Revoke SPF") {
        detail.authorized = false;
        detail.paused = true;
      } else {
        try {
          await verifyExit(name, detail);
        } catch {
          return res.status(422).json({
            pairingError:
              "Verification failed. Check the hostname, public IPv4, HTTPS certificate and controller public key on the exit.",
          });
        }
        detail.verified = true;
        if (kind === "Authorize SPF" || kind === "Enable exit") {
          if (kind === "Authorize SPF") await authorizeExit(name, detail);
          else {
            if (!(await exitRecords({ name, detail })).every((r) => r.ok))
              throw Error();
            if (!detail.authorized || req.body.confirm !== true) throw Error();
            const cfg = bounceConfig();
            if (cfg) {
              const nodes = await receivers(cfg);
              const domains = await list("Domains");
              if (!nodes.length || !domains.length) throw Error();
              for (const receiver of nodes)
                if (
                  (await checkListener(receiver, dispatch)).starttls !==
                  "verified"
                )
                  throw Error();
              for (const sender of domains)
                if (
                  !(await health(sender.name, { name, detail })).every(
                    (r) => r.ok,
                  )
                )
                  throw Error();
            }
            const { listed, status } = await checkExit({ name, detail });
            if (listed)
              notice =
                "Delivery enabled, but this exit is on a blocklist. It is skipped until a check shows it is not listed.";
            else if (status === "unknown")
              notice =
                "Delivery enabled. The blocklist check gave no answer, so its status is unknown.";
            detail.paused = false;
          }
        }
      }
      let changed = await one(
        "update resources set detail=$2 where kind='Exit Nodes' and name=$1 and detail=$3::jsonb returning name",
        [name, detail, previous],
      );
      if (!changed) throw Error();
      return res.json({
        secret:
          kind === "Verify exit"
            ? "Signature verified. No mail sent."
            : notice,
      });
    }
    case "Scan":
      await scan(true);
      return res.json({ secret: "Scan complete" });
    case "Check updater":
    case "Update": {
      if (kind === "Update" && req.body.confirm !== true) throw Error();
      if (name !== undefined && (typeof name !== "string" || !name))
        throw Error();
      return res.json({
        secret: await manageUpdate(name, kind === "Check updater"),
      });
    }
    default:
      throw Error();
  }
  if (typeof name !== "string" || !name.trim() || name.length > 253)
    throw Error();
  await add(kind, name, detail);
  res.json({ secret });
});
app.use(express.static("dist"));
app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  let status = [409, 413, 422, 429, 503].includes(error.status)
    ? error.status
    : temporary(error)
      ? 503
      : 400;
  if (status === 503) res.set("Retry-After", "30");
  if (error instanceof disposable.DisposableError)
    return res
      .status(422)
      .json({ success: false, message: error.message, data: null });
  if (req.path.startsWith("/v1/"))
    return res.status(status).json({ error: { message: "Request rejected" } });
  res.status(status).json({
    success: false,
    message: error instanceof Refusal
      ? error.detail
      : status === 503
        ? "Temporarily unable to queue email."
        : "Request rejected. Check credentials, fields, DNS and duplicates.",
    data: null,
  });
});
let smtp;
if (env.SMTP_PEM) {
  smtp = await startMail();
}
app.listen(Number(env.PORT || 3000), "0.0.0.0");
async function loop(fn, ms) {
  try {
    await fn();
  } catch {
    console.warn("Background operation unavailable");
  } finally {
    setTimeout(() => loop(fn, ms), ms);
  }
}
loop(disposable.daily, 3600000);
loop(tick, 2000);
loop(scan, 300000);
loop(checkDue, 300000);
loop(
  () =>
    q(
      "update complaints set note=null where note is not null and received<now()-interval '30 days'",
    ),
  86400000,
);
loop(
  () =>
    q("delete from submission_refusals where created<now()-interval '30 days'"),
  86400000,
);
loop(notify, 1000);

loop(async () => {
  if (await get("managedSPF")) await sync();
}, 300000);
