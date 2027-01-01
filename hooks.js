import https from "node:https";
import { createHmac } from "node:crypto";
import { domain, lookup, safe } from "./dns.js";
import { one, q, random } from "./db.js";
export async function hookTarget(value) {
  let url = new URL(value);
  if (
    url.protocol !== "https:" ||
    url.port ||
    url.username ||
    url.password ||
    url.hash
  )
    throw Error();
  let host = domain(url.hostname);
  let addresses = await lookup(host, "A");
  if (!addresses.length || !addresses.every(safe)) throw Error();
  return {
    host: addresses[0],
    servername: host,
    path: url.pathname + url.search,
  };
}
export async function sendEvent(webhook, payload, resolve = hookTarget) {
  let target = await resolve(webhook.callback_url);
  let body = JSON.stringify(payload);
  return new Promise((resolve, reject) => {
    let req = https.request(
      {
        ...target,
        method: "POST",
        agent: false,
        signal: AbortSignal.timeout(8000),
        headers: {
          host: target.servername,
          "content-type": "application/json",
          "x-maileroo-signature": createHmac("sha256", webhook.secret)
            .update(body)
            .digest("hex"),
        },
      },
      (response) => {
        response.destroy();
        if (response.statusCode >= 200 && response.statusCode < 300) resolve();
        else reject(Error());
      },
    );
    req.on("error", reject).end(body);
  });
}
export const hookSchema = `
create table if not exists notifications(id bigserial primary key,hook integer references resources(id) on delete cascade,event jsonb,tries int default 0,due timestamptz default now());
create index if not exists pending_notifications on notifications(due) where tries<5;
create or replace function mail_event() returns trigger language plpgsql as $$
declare action text;
begin
if tg_op='INSERT' then action=case when new.state='suppressed' then 'rejected' else 'accepted' end;
elsif new.opened is distinct from old.opened then action='opened';
elsif new.clicked is distinct from old.clicked then action='clicked';
elsif new.state is distinct from old.state then action=case new.state when 'accepted' then 'mx_accepted' when 'bounced' then 'failed' when 'suppressed' then 'rejected' else new.state end;
end if;
if action is not null and action!='sending' then
insert into notifications(hook,event)
select h.id,jsonb_build_object('domain_id',d.id,'event_type',action,'inserted_at',now(),'event_time',floor(extract(epoch from now())),'message_reference_id',new.ref,'message_id',new.ref,'tags',m.body->'tags','event_data',jsonb_build_object('from',jsonb_build_array(m.sender),'to',jsonb_build_array(new.recipient)))
from resources h join messages m on m.ref=new.ref join resources d on d.kind='Domains' and d.name=split_part(m.sender,'@',2)
where h.kind='Webhooks' and (h.detail->'event_types'='[]'::jsonb or h.detail->'event_types' ? action) and (h.detail->'domains'='[]'::jsonb or h.detail->'domains' @> jsonb_build_array(d.id));
end if;
return new;
end $$;
create or replace trigger mail_event after insert or update on deliveries for each row execute function mail_event();
`;
export async function notify() {
  let row =
    await one(`with pending as (select id from notifications where tries<5 and due<=now() order by due limit 1 for update skip locked)
update notifications n set tries=tries+1,due=now()+interval '1 minute'*power(3,tries) from pending,resources r where n.id=pending.id and r.id=n.hook returning n.id,n.event,r.detail`);
  if (!row) return;
  await sendEvent(row.detail, { ...row.event, event_id: String(row.id) });
  await q("delete from notifications where id=$1", [row.id]);
}
export function webhooks(app, listing) {
  app.get(
    "/v1/webhooks",
    listing(
      "webhooks",
      "select id,detail->>'callback_url' callback_url,detail->'domains' domains,detail->'event_types' event_types from resources where kind='Webhooks' order by id",
    ),
  );
  async function save(req, res) {
    let existing = req.params.id
      ? await one(
          "select detail from resources where kind='Webhooks' and id=$1",
          [req.params.id],
        )
      : null;
    if (req.params.id && !existing) return res.sendStatus(404);
    let {
      callback_url,
      domains = [],
      event_types = [],
    } = { ...existing?.detail, ...req.body };
    await hookTarget(callback_url);
    if (
      !Array.isArray(domains) ||
      !domains.every(Number.isInteger) ||
      !Array.isArray(event_types) ||
      !event_types.every((v) => typeof v === "string")
    )
      throw Error();
    let detail = {
      callback_url,
      domains,
      event_types,
      secret: existing?.detail.secret || random(),
    };
    let row = existing
      ? await one(
          "update resources set detail=$2 where kind='Webhooks' and id=$1 returning id",
          [req.params.id, detail],
        )
      : await one(
          "insert into resources(kind,name,detail) values('Webhooks',$1,$2) returning id",
          [random(12), detail],
        );
    res
      .status(existing ? 200 : 201)
      .json({
        data: {
          id: row.id,
          callback_url,
          domains,
          event_types,
          shared_secret: existing ? undefined : detail.secret,
        },
      });
  }
  app.post("/v1/webhooks", save);
  app.patch("/v1/webhooks/:id", save);
  app.delete("/v1/webhooks/:id", async (req, res) =>
    res.sendStatus(
      (await one(
        "delete from resources where kind='Webhooks' and id=$1 returning id",
        [req.params.id],
      ))
        ? 204
        : 404,
    ),
  );
}
