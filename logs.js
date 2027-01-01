import { checkRecipients } from "./disposable.js";
import { one, q, origin, random } from "./db.js";
import { mx } from "./dns.js";
import { compose, enqueue } from "./queue.js";
export function logs(app) {
  app.post("/v1/logs/search", async (req, res) => {
    let f = req.body?.filters || {},
      page = Math.max(1, Number(req.body?.page || 1));
    let values = [],
      where = [];
    function criterion(fragment, value) {
      if (value) {
        values.push(value);
        where.push(fragment.replace("?", "$" + values.length));
      }
    }
    criterion("ref=?", f.reference_id);
    criterion("ref=?", f.message_id?.replace(/[<>]/g, "").split("@")[0]);
    criterion("sender=?", f.sender);
    criterion("recipient=?", f.recipient);
    criterion("subject=?", f.subject);
    criterion("created>=to_timestamp(?)", f.datetime_from);
    criterion("created<=to_timestamp(?)", f.datetime_to);
    criterion("state=?", f.log_type?.toLowerCase());
    if (f.tags?.length) {
      let tags = f.tags.map(({ name, value }) => {
        values.push(JSON.stringify({ [name]: value }));
        return "body->'tags' @> $" + values.length + "::jsonb";
      });
      where.push(
        "(" + tags.join(f.tags_operator === "OR" ? " or " : " and ") + ")",
      );
    }
    let sql =
      " from messages join deliveries using(ref) " +
      (where.length ? "where " + where.join(" and ") : "");
    let { total } = await one(
      "select count(distinct ref)::int total" + sql,
      values,
    );
    let items = await q(
      "select ref message_id,ref reference_id,subject,sender,created,body->'tags' tags,array_agg(recipient) recipients,array_agg(state) states" +
        sql +
        " group by ref,subject,sender,created,body->'tags' order by created " +
        (f.sort_dir === 1 ? "asc" : "desc") +
        " limit 25 offset $" +
        (values.length + 1),
      [...values, (page - 1) * 25],
    );
    res.json({
      data: { items, page, total, total_pages: Math.ceil(total / 25) },
    });
  });
  app.post("/v1/logs/email/:id/resend", async (req, res) => {
    let row = await one("select * from messages where ref=$1", [req.params.id]);
    if (!row) return res.sendStatus(404);
    let deliveries = await q(
      "select recipient,state from deliveries where ref=$1",
      [row.ref],
    );
    if (
      !deliveries.length ||
      deliveries.some((d) => d.state !== "delivered") ||
      !(await one(
        "select 1 from resources where kind='Domains' and name=split_part($1,'@',2)",
        [row.sender],
      ))
    )
      return res.sendStatus(422);
    let recipients = deliveries.map((d) => d.recipient);
    await checkRecipients(recipients, row.sender, "resend");
    for (let domain of new Set(recipients.map((r) => r.split("@")[1])))
      await mx(domain);
    let ref = random(12);
    await enqueue([
      {
        ref,
        owner: "account:" + req.accountId,
        body: {
          ...row.body,
          messageId: "<" + ref + "@" + row.sender.split("@")[1] + ">",
        },
        sender: row.sender,
        recipients,
        due: new Date(),
        resentFrom: row.ref,
      },
    ]);
    res.json({ data: { reference_id: ref } });
  });
  let renders = new Map();
  setInterval(() => {
    for (let [id, row] of renders)
      if (row.until < Date.now()) renders.delete(id);
  }, 60000).unref();
  app.get("/v1/logs/email/:id{/:action}", async (req, res) => {
    let row = await one("select * from messages where ref=$1", [req.params.id]);
    if (!row) return res.sendStatus(404);
    if (req.params.action === "render") {
      let id = random();
      renders.set(id, { ref: row.ref, until: Date.now() + 300000 });
      return res.json({ data: { url: origin + "/render/" + id } });
    }
    if (req.params.action) return res.sendStatus(404);
    let { raw } = await compose({
      ...row,
      body: { ...row.body, tracking: false },
    });
    let to = (
      await q("select recipient from deliveries where ref=$1", [row.ref])
    ).map((r) => r.recipient);
    res.json({
      data: {
        from: row.sender,
        to,
        raw_email: Buffer.from(raw, "base64").toString(),
        collected_on: row.created,
      },
    });
  });
  app.get("/render/:id", async (req, res) => {
    let row = renders.get(req.params.id);
    if (!row || row.until < Date.now()) return res.sendStatus(404);
    let { body } = await one("select body from messages where ref=$1", [
      row.ref,
    ]);
    res
      .set(
        "Content-Security-Policy",
        "sandbox; default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
      )
      .type(body.html ? "html" : "text")
      .send(body.html || body.text);
  });
}
