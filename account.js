import { q, one, hash, suppress } from "./db.js";
import { email } from "./queue.js";
export function account(app) {
  app.use("/v1", async (req, res, next) => {
    const key = req.get("authorization")?.match(/^Bearer (\S+)$/i)?.[1];
    if (
      !key ||
      !(await one(
        "select 1 from resources where kind='Account Keys' and detail->>'hash'=$1",
        [hash(key)],
      ))
    )
      return res.status(401).json({ error: { message: "Unauthorized" } });
    next();
  });
  app.get("/v1/statistics/summary", async (req, res) => {
    let aggregate =
      await one(`select count(*) filter(where state='accepted')::int accepted,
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
      data: { aggregate: { ...aggregate, delivered: null }, country_data },
    });
  });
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
      "select name domain_name from resources where kind='Domains' order by name",
    ),
  );
  app.post(
    "/v1/logs/search",
    listing(
      "items",
      "select ref reference_id,subject,sender,created,array_agg(recipient) recipients,array_agg(state) states from messages join deliveries using(ref) group by ref,subject,sender,created order by created desc",
    ),
  );
  app.get(
    "/v1/suppressions",
    listing(
      "suppressions",
      "select email email_address,reason from suppressed order by created desc",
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
    let rows = await q(
      "delete from suppressed where email=$1 returning email",
      [email(req.params.identifier)],
    );
    res.status(rows.length ? 204 : 404).end();
  });
}
