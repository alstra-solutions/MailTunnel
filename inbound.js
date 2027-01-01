import { one, q, random } from "./db.js";
import { hookTarget, sendEvent } from "./hooks.js";
import { email } from "./queue.js";
import { simpleParser } from "mailparser";
export const inboundSchema = `
create table if not exists inbound_routes(
id text primary key,domain_id integer references resources(id) on delete cascade,
settings jsonb not null,created_at timestamptz default now());
create table if not exists inbound_tests(created timestamptz default now());
create table if not exists inbound_receipts(domain_id integer,event_id text,created timestamptz default now(),primary key(domain_id,event_id));
`;
function route(row, domain) {
  return {
    id: row.id,
    domain_id: domain.id,
    domain_name: domain.name,
    user_id: 1,
    ...row.settings,
    created_at: row.created_at,
  };
}
export function matching(routes, recipient, headers) {
  let hits = [];
  for (let rule of routes) {
    let match =
      rule.expression_type === "catch_all" ||
      (rule.expression_type === "match_recipient" &&
        recipient === rule.recipient) ||
      (rule.expression_type === "match_header" &&
        headers.some(
          (h) =>
            h.key === rule.header_name &&
            h.line.slice(h.line.indexOf(":") + 1).trim() ===
              rule.header_content,
        ));
    if (match) {
      hits.push(rule);
      if (rule.stop) break;
    }
  }
  return hits;
}
export async function validateRoute(input, domain, check = hookTarget) {
  let {
    description,
    expression_type,
    header_name,
    header_content,
    recipient,
    forward_list,
    priority,
    stop = false,
  } = input;
  if (
    typeof description !== "string" ||
    description.length < 3 ||
    description.length > 255 ||
    !Number.isInteger(priority) ||
    priority < 1 ||
    priority > 100 ||
    typeof stop !== "boolean" ||
    !Array.isArray(forward_list) ||
    !forward_list.length ||
    forward_list.length > 5
  )
    throw Error();
  for (let flag of [
    "regex_enabled",
    "dmarc_alignment",
    "require_spf",
    "require_dkim",
    "skip_spam_check",
    "custom_expression",
  ])
    if (input[flag]) throw Error();
  if (
    !["match_header", "match_recipient", "catch_all"].includes(expression_type)
  )
    throw Error();
  if (expression_type === "match_header") {
    if (
      typeof header_name !== "string" ||
      !/^[-a-z0-9]{1,128}$/i.test(header_name) ||
      typeof header_content !== "string" ||
      !header_content
    )
      throw Error();
    header_name = header_name.toLowerCase();
  }
  if (expression_type === "match_recipient") {
    recipient = email(recipient);
    if (recipient.split("@")[1] !== domain) throw Error();
  }
  for (let url of forward_list) await check(url);
  return {
    description,
    expression_type,
    header_name,
    header_content,
    recipient,
    forward_list: [...new Set(forward_list)],
    priority,
    stop,
  };
}
export function inbound(app, base) {
  const path = base + "/inbound-routes";
  app.get(path, async (req, res) => {
    let page = Math.max(1, Number(req.query.page || 1)),
      search = String(req.query.search || "").toLowerCase();
    let rows = await q(
      "select * from inbound_routes where domain_id=$1 order by (settings->>'priority')::int,id",
      [req.sender.id],
    );
    if (search)
      rows = rows.filter((r) =>
        [
          "description",
          "recipient",
          "header_name",
          "header_content",
          "expression_type",
        ].some((k) =>
          String(r.settings[k] || "")
            .toLowerCase()
            .includes(search),
        ),
      );
    res.json({
      data: {
        items: rows
          .slice((page - 1) * 10, page * 10)
          .map((r) => route(r, req.sender)),
        page,
        total_pages: Math.ceil(rows.length / 10),
      },
    });
  });
  app.post(path + "/test-callback", async (req, res) => {
    let { callback_url } = req.body;
    await hookTarget(callback_url);
    let hit = await one(
      `insert into inbound_tests(created) select now() where (select count(*) from inbound_tests where created>now()-interval '1 day')<128 returning created`,
    );
    if (!hit) return res.sendStatus(429);
    let result = await sendEvent(
      { callback_url, secret: random() },
      { event_type: "test", domain_id: req.sender.id, event_id: random(12) },
    );
    res.json({
      data: { result: { response_code: result, response_body: "" } },
    });
  });
  async function save(req, res) {
    let data = await validateRoute(req.body, req.sender.name);
    let row = req.params.routeId
      ? await one(
          "update inbound_routes set settings=$3 where domain_id=$1 and id=$2 returning *",
          [req.sender.id, req.params.routeId, data],
        )
      : await one(
          "insert into inbound_routes(id,domain_id,settings) values($1,$2,$3) returning *",
          [random(12), req.sender.id, data],
        );
    if (!row) return res.sendStatus(404);
    res
      .status(req.params.routeId ? 200 : 201)
      .json({ data: route(row, req.sender) });
  }
  app.post(path, save);
  app.put(path + "/:routeId", save);
  app.get(path + "/:routeId", async (req, res) => {
    let row = await one(
      "select * from inbound_routes where domain_id=$1 and id=$2",
      [req.sender.id, req.params.routeId],
    );
    if (!row) return res.sendStatus(404);
    res.json({ data: route(row, req.sender) });
  });
  app.delete(path + "/:routeId", async (req, res) =>
    res.sendStatus(
      (await one(
        "delete from inbound_routes where domain_id=$1 and id=$2 returning id",
        [req.sender.id, req.params.routeId],
      ))
        ? 204
        : 404,
    ),
  );
  // Only a trusted upstream receiver can submit a prefiltered message here.
  // Bounce mailbox contents and authenticated outbound submissions are never forwarded.
  app.post(base + "/inbound", async (req, res) => {
    if (
      !process.env.INBOUND_SIGNING_KEY ||
      process.env.INBOUND_SIGNING_KEY.length < 32
    )
      return res.sendStatus(503);
    let { event_id, raw_email } = req.body,
      recipient = email(req.body.recipient);
    if (
      !/^[a-zA-Z0-9_-]{12,96}$/.test(event_id) ||
      typeof event_id !== "string" ||
      typeof raw_email !== "string" ||
      !raw_email ||
      Buffer.byteLength(raw_email) > 2e6 ||
      recipient.split("@")[1] !== req.sender.name
    )
      throw Error();
    let rows = await q(
      "select settings from inbound_routes where domain_id=$1 order by (settings->>'priority')::int,id",
      [req.sender.id],
    );
    let parsed = await simpleParser(Buffer.from(raw_email), {
      skipHtmlToText: true,
      skipTextToHtml: true,
      skipImageLinks: true,
    });
    let hits = matching(
      rows.map((r) => r.settings),
      recipient,
      parsed.headerLines,
    );
    let urls = [...new Set(hits.flatMap((r) => r.forward_list))];
    if (urls.length > 10) throw Error();
    if (
      !(await one(
        "insert into inbound_receipts(domain_id,event_id) values($1,$2) on conflict do nothing returning event_id",
        [req.sender.id, event_id],
      ))
    )
      return res.sendStatus(409);
    let payload = {
      event_type: "inbound",
      event_id,
      recipient,
      domain_id: req.sender.id,
      raw_email,
    };
    let results = await Promise.allSettled(
      urls.map((callback_url) =>
        sendEvent(
          { callback_url, secret: process.env.INBOUND_SIGNING_KEY },
          payload,
        ),
      ),
    );
    res.json({
      data: {
        matched: hits.length,
        accepted: results.filter((r) => r.status === "fulfilled").length,
        failed: results.filter((r) => r.status === "rejected").length,
      },
    });
  });
}
