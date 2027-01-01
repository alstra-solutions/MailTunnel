import { editor } from "./editor.js";
import { applications } from "./applications.js";
import { logs } from "./logs.js";
import { q, one, hash, suppress } from "./db.js";
import { resources } from "./resources.js";
import { webhooks } from "./hooks.js";
import { email } from "./queue.js";
export function account(app) {
  app.use("/v1", async (req, res, next) => {
    const key = req.get("authorization")?.match(/^Bearer (\S+)$/i)?.[1];
    const account =
      key &&
      (await one(
        "select id from resources where kind='Account Keys' and detail->>'hash'=$1",
        [hash(key)],
      ));
    if (!account)
      return res.status(401).json({ error: { message: "Unauthorized" } });
    req.accountId = account.id;
    next();
  });
  const unavailable = (req, res) =>
    res
      .status(501)
      .json({
        error: {
          message:
            "Hosted address provisioning is unavailable. Manage owned exits in the console.",
        },
      });
  app.post("/v1/dedicated-ips", unavailable);
  app.delete("/v1/dedicated-ips/:id", unavailable);
  app.get("/v1/dedicated-ips", async (req, res) => {
    let ip_addresses = await q(
      "select id,name hostname,detail->>'ip' ip_address from resources where kind='Exit Nodes' and detail->>'verified'='true'",
    );
    res.json({
      data: {
        ip_addresses,
        can_claim: false,
        how_many_left: 0,
        has_dedicated_ip: ip_addresses.length,
      },
    });
  });
  app.get("/v1/statistics/summary", async (req, res) => {
    let aggregate =
      await one(`select count(*) filter(where state='delivered')::int delivered,count(*) filter(where state='accepted')::int accepted,
count(*) filter(where state='bounced')::int bounced,
count(opened)::int opens,count(clicked)::int clicks,
count(*) filter(where state='suppressed')::int suppressions from deliveries`);
    let country_data = Object.fromEntries(
      (
        await q(
          "select country,count(opened)::int opens,count(clicked)::int clicks from deliveries where country is not null group by country",
        )
      ).map(({ country, ...counts }) => [country, counts]),
    );
    res.json({
      data: { aggregate: aggregate, country_data },
    });
  });
  app.get("/v1/account", (req, res) =>
    res.json({ data: { user_id: 1, name: "Administrator" } }),
  );
  app.get("/v1/statistics/timeline", async (req, res) => {
    let rows = await q(
      "select to_char(created at time zone 'UTC','YYYY-MM-DD') date,count(*) filter(where state='delivered')::int delivered,count(*) filter(where state='accepted')::int accepted,count(*) filter(where state='bounced')::int bounced,count(opened)::int opens,count(clicked)::int clicks,count(*) filter(where state='suppressed')::int suppressions from deliveries join messages using(ref) group by 1 order by 1 desc limit 365",
    );
    res.json({
      data: rows.map(({ date, ...aggregate }) => ({
        date,
        summary: {
          aggregate: aggregate,
          country_data: {},
        },
      })),
    });
  });
  applications(app);
  editor(app);
  resources(app, listing);
  webhooks(app, listing);
  function listing(key, sql) {
    return async (req, res) => {
      const page = Math.max(1, Number(req.query.page || 1)),
        per_page = Math.min(100, Math.max(1, Number(req.query.per_page || 25)));
      let rows = await q(sql + " limit $1 offset $2", [
        per_page,
        (page - 1) * per_page,
      ]);
      let { total } = await one(
        "select count(*)::int total from (" + sql + ") items",
      );
      res.json({
        data: {
          [key]: rows,
          total,
          page,
          per_page,
          total_pages: Math.ceil(total / per_page),
        },
      });
    };
  }
  app.get(
    "/v1/domains",
    listing(
      "domains",
      "select id,name domain_name from resources where kind='Domains' order by name",
    ),
  );
  logs(app);
  app.get(
    "/v1/suppressions",
    listing(
      "suppressions",
      "select id,email email_address,reason from suppressed order by created desc",
    ),
  );
  app.post("/v1/suppressions", async (req, res) => {
    await suppress(
      email(req.body.email_address),
      String(req.body.reason || "Manual").slice(0, 500),
    );
    res.status(201).json({ data: null });
  });
  app.delete("/v1/suppressions/:identifier", async (req, res) => {
    let id = req.params.identifier;
    let rows = /^[0-9]+$/.test(id)
      ? await q("delete from suppressed where id=$1 returning email", [id])
      : await q("delete from suppressed where email=$1 returning email", [
          email(id),
        ]);
    res.status(rows.length ? 204 : 404).end();
  });
}
