import { pool } from "./db.js";
export async function usage(name, client = pool) {
  const {
    rows: [counts],
  } = await client.query(
    `
with period as (select date_trunc('hour',now(),'UTC') h,date_trunc('month',now(),'UTC') m)
select count(recipient) filter(where created>=h)::int hourly_sent,count(recipient)::int monthly_sent,
h+interval '1 hour' hourly_limit_resets_at,m+interval '1 month' monthly_limit_resets_at
from period left join messages on created>=m and split_part(sender,'@',2)=$1
left join deliveries using(ref) group by h,m`,
    [name],
  );
  return counts;
}
export async function enforceLimits(db, batch) {
  let totals = new Map();
  for (let { sender, recipients } of batch) {
    let name = sender.split("@")[1];
    totals.set(name, (totals.get(name) || 0) + recipients.length);
  }
  for (let name of [...totals.keys()].sort()) {
    let {
      rows: [domain],
    } = await db.query(
      "select detail from resources where kind='Domains' and name=$1 for update",
      [name],
    );
    if (!domain) throw Error();
    if (!domain.detail.hourly_send_limit && !domain.detail.monthly_send_limit)
      continue;
    let counts = await usage(name, db);
    for (let period of ["hourly", "monthly"]) {
      let max = domain.detail[period + "_send_limit"];
      if (max && counts[period + "_sent"] + totals.get(name) > max)
        throw Object.assign(Error("Domain limit"), { status: 429 });
    }
  }
}
