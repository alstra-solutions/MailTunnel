import { inbound } from "./inbound.js";
import { usage } from "./limits.js";
import { one, q, random, hash, find, host, smtpHost, origin } from "./db.js";
import { domain } from "./dns.js";
import { health } from "./health.js";
import { email } from "./queue.js";
import { generateKeyPairSync } from "node:crypto";
export async function senderDomain(name) {
  name = domain(name);
  if ([host, smtpHost].includes(name) || (await find("Exit Nodes", name)))
    throw Error();
  let pair = generateKeyPairSync("rsa", { modulusLength: 2048 });
  return {
    private: pair.privateKey.export({ format: "pem", type: "pkcs8" }),
    public: pair.publicKey
      .export({ format: "der", type: "spki" })
      .toString("base64"),
  };
}
function label(name, max = 128) {
  if (typeof name !== "string" || !name.trim() || name.length > max)
    throw Error();
  return name;
}
export function resources(app, listing) {
  app.get(
    "/v1/templates",
    listing(
      "templates",
      "select name::bigint id,detail->>'name' name,detail->>'subject' subject from resources where kind='Templates' order by id",
    ),
  );
  app.post("/v1/templates", async (req, res) => {
    let { name, type, html, subject } = req.body;
    if (
      !["editor", "html"].includes(type) ||
      (type === "html" && typeof html !== "string")
    )
      throw Error();
    let detail = { name: label(name), html: html || "", subject };
    let row = await one(
      "insert into resources(kind,name,detail) values('Templates',nextval('template_ids')::text,$1) returning name::int id",
      [detail],
    );
    res.status(201).json({ data: { ...row, ...detail } });
  });
  app.get("/v1/templates/:id", async (req, res) => {
    let detail = await find("Templates", req.params.id);
    if (!detail) return res.sendStatus(404);
    res.json({ data: { ...detail, id: Number(req.params.id) } });
  });
  app.patch("/v1/templates/:id", async (req, res) => {
    let { name = req.body.template_name, subject, html } = req.body;
    if (name !== undefined) label(name);
    if (html !== undefined && typeof html !== "string") throw Error();
    let row = await one(
      "update resources set detail=detail||$2::jsonb where kind='Templates' and name=$1 returning detail",
      [req.params.id, { name, subject, html }],
    );
    if (!row) return res.sendStatus(404);
    res.json({ data: { ...row.detail, id: Number(req.params.id) } });
  });
  app.delete("/v1/templates/:id", async (req, res) =>
    res.sendStatus(
      (await one(
        "delete from resources where kind='Templates' and name=$1 returning id",
        [req.params.id],
      ))
        ? 204
        : 404,
    ),
  );
  app.post("/v1/domains", async (req, res) => {
    if (req.body.type !== "custom") throw Error();
    let name = domain(req.body.domain_name);
    let data = await one(
      "insert into resources(kind,name,detail) values('Domains',$1,$2) returning id,name domain_name",
      [name, await senderDomain(name)],
    );
    res.status(201).json({ data });
  });
  let base = "/v1/domains/:domainId";
  app.param("domainId", async (req, res, next, id) => {
    let row = await one(
      "select * from resources where kind='Domains' and id=$1",
      [id],
    );
    if (!row) return res.sendStatus(404);
    req.sender = row;
    next();
  });
  inbound(app, base);
  app.get(base, (req, res) =>
    res.json({
      data: {
        id: req.sender.id,
        domain_name: req.sender.name,
        is_disabled: false,
      },
    }),
  );
  app.delete(base, async (req, res) => {
    let row = await one(
      "delete from resources where kind='Domains' and id=$1 and not exists(select from resources where detail->>'domain'=$2 or (kind='Identities' and split_part(name,'@',2)=$2)) returning id",
      [req.sender.id, req.sender.name],
    );
    res.sendStatus(row ? 204 : 409);
  });
  app.post(base + "/scan-dns", async (req, res) =>
    res.json({ data: await health(req.sender.name) }),
  );
  app.get(base + "/settings", async (req, res) => {
    let {
      interaction_tracking = false,
      hourly_send_limit = null,
      monthly_send_limit = null,
    } = req.sender.detail;
    res.json({
      data: {
        interaction_tracking,
        hourly_send_limit,
        monthly_send_limit,
        is_disabled: false,
        custom_hostname_tracking: false,
        ...(await usage(req.sender.name)),
      },
    });
  });
  app.patch(base + "/settings", async (req, res) => {
    for (let [k, v] of Object.entries(req.body)) {
      if (k === "interaction_tracking" && typeof v === "boolean") continue;
      if (
        ["hourly_send_limit", "monthly_send_limit"].includes(k) &&
        (v === null || (Number.isSafeInteger(v) && v >= 1))
      )
        continue;
      throw Error();
    }
    if (!Object.keys(req.body).length) throw Error();
    await q("update resources set detail=detail||$2::jsonb where id=$1", [
      req.sender.id,
      req.body,
    ]);
    res.json({ data: req.body });
  });
  app.get(base + "/analytics", async (req, res) =>
    res.json({
      data: await one(
        "select count(*)::int recipients,count(opened)::int opened,count(clicked)::int clicked,count(*) filter(where state='accepted')::int accepted,count(*) filter(where state='bounced')::int bounced from deliveries join messages using(ref) where split_part(sender,'@',2)=$1",
        [req.sender.name],
      ),
    }),
  );
  app.post(base + "/logs/search", async (req, res) =>
    res.json({
      data: {
        items: await q(
          "select ref message_id,subject,sender,recipient,state,created from deliveries join messages using(ref) where split_part(sender,'@',2)=$1 order by created desc limit 100",
          [req.sender.name],
        ),
      },
    }),
  );
  for (let [path, kind] of [
    ["smtp-accounts", "SMTP"],
    ["sending-keys", "API Keys"],
  ]) {
    let smtp = kind === "SMTP",
      route = base + "/" + path;
    app.get(route, async (req, res) => {
      let rows = await q(
        "select id,name from resources where kind=$1 and detail->>'domain'=$2 order by id",
        [kind, req.sender.name],
      );
      res.json({
        data: {
          [smtp ? "smtp_accounts" : "sending_keys"]: rows.map(
            ({ name, id }) => ({ id, [smtp ? "email_address" : "name"]: name }),
          ),
        },
      });
    });
    async function issue(req, res) {
      let name,
        secret = random(),
        row;
      if (req.params.id)
        row = await one(
          "update resources set detail=detail||$4::jsonb where kind=$1 and detail->>'domain'=$2 and id=$3 returning id,name",
          [kind, req.sender.name, req.params.id, { hash: hash(secret) }],
        );
      else {
        name = smtp
          ? email(label(req.body.alias, 64) + "@" + req.sender.name)
          : label(req.body.name, 32);
        row = await one(
          "insert into resources(kind,name,detail) values($1,$2,$3) returning id,name",
          [kind, name, { domain: req.sender.name, hash: hash(secret) }],
        );
      }
      if (!row) return res.sendStatus(404);
      res.status(req.params.id ? 200 : 201).json({
        data: {
          id: row.id,
          [smtp ? "email_address" : "name"]: row.name,
          [smtp ? "password" : "sending_key"]: secret,
        },
      });
    }
    app.post(route, issue);
    app.post(route + "/:id/" + (smtp ? "reset-password" : "rotate"), issue);
    if (!smtp)
      app.patch(route + "/:id", async (req, res) => {
        let row = await one(
          "update resources set name=$4 where kind=$1 and detail->>'domain'=$2 and id=$3 returning id,name",
          [kind, req.sender.name, req.params.id, label(req.body.name, 32)],
        );
        if (!row) return res.sendStatus(404);
        res.json({ data: row });
      });
    app.delete(route + "/:id", async (req, res) =>
      res.sendStatus(
        (await one(
          "delete from resources where kind=$1 and detail->>'domain'=$2 and id=$3 returning id",
          [kind, req.sender.name, req.params.id],
        ))
          ? 204
          : 404,
      ),
    );
  }
}
