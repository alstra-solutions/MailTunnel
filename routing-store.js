import { pool, q, one } from "./db.js";
import { penalty, providerAliases, weight } from "./routing.js";

export async function routingTransaction(work) {
  const db = await pool.connect();
  try {
    await db.query("begin");
    await db.query("select pg_advisory_xact_lock(72086)");
    const result = await work(db);
    await db.query("commit");
    return result;
  } catch (error) {
    await db.query("rollback");
    throw error;
  } finally {
    db.release();
  }
}

export async function providerFor(domain, routes) {
  const aliases = providerAliases(routes);
  return routingTransaction(async (db) => {
    const { rows } = await db.query(
      "select distinct provider from routing_aliases where alias=any($1) order by provider",
      [aliases],
    );
    const provider = rows[0]?.provider || aliases[0].slice(7);
    await db.query(
      "insert into routing_providers(id) values($1) on conflict do nothing",
      [provider],
    );
    for (const other of rows.slice(1)) {
      await db.query(
        `insert into routing_exits select $1,exit,strikes,cooldown,classification,response,rejected,mode from routing_exits where provider=$2
         on conflict(provider,exit) do update set
         strikes=greatest(routing_exits.strikes,excluded.strikes),cooldown=greatest(routing_exits.cooldown,excluded.cooldown),
         classification=case when routing_exits.rejected is null or excluded.rejected>routing_exits.rejected then excluded.classification else routing_exits.classification end,
         response=case when routing_exits.rejected is null or excluded.rejected>routing_exits.rejected then excluded.response else routing_exits.response end,
         rejected=greatest(routing_exits.rejected,excluded.rejected),
         mode=case when 'exclude' in (routing_exits.mode,excluded.mode) then 'exclude' when 'pin' in (routing_exits.mode,excluded.mode) then 'pin' else 'auto' end`,
        [provider, other.provider],
      );
      await db.query(
        "update routing_aliases set provider=$1 where provider=$2",
        [provider, other.provider],
      );
      await db.query(
        "update routing_domains set provider=$1 where provider=$2",
        [provider, other.provider],
      );
      await db.query("delete from routing_exits where provider=$1", [
        other.provider,
      ]);
      await db.query("delete from routing_providers where id=$1", [
        other.provider,
      ]);
    }
    await db.query(
      "insert into routing_aliases select unnest($2::text[]),$1 on conflict do nothing",
      [provider, aliases],
    );
    await db.query(
      "insert into routing_domains values($1,$2,$3) on conflict(domain) do update set provider=excluded.provider,routes=excluded.routes where (routing_domains.provider,routing_domains.routes) is distinct from (excluded.provider,excluded.routes)",
      [domain, provider, JSON.stringify(routes)],
    );
    const {
      rows: [cursor],
    } = await db.query(
      "update routing_providers set turn=turn+1 where id=$1 returning turn",
      [provider],
    );
    const { rows: states } = await db.query(
      "select * from routing_exits where provider=$1",
      [provider],
    );
    return {
      provider,
      turn: Number(cursor.turn),
      states: new Map(states.map((row) => [row.exit, row])),
    };
  });
}

export async function recordRoute(db, domain, exit, classification, response) {
  const {
    rows: [mapping],
  } = await db.query("select provider from routing_domains where domain=$1", [
    domain,
  ]);
  if (!mapping) return;
  const args = [mapping.provider, exit];
  if (classification === "accepted") {
    await db.query(
      "update routing_exits set strikes=greatest(0,strikes-1) where provider=$1 and exit=$2 and strikes>0",
      args,
    );
  } else if (["reputation", "network"].includes(classification)) {
    const {
      rows: [current],
    } = await db.query(
      "select strikes from routing_exits where provider=$1 and exit=$2",
      args,
    );
    const { strikes, cooldown } = penalty(current, classification);
    await db.query(
      `insert into routing_exits(provider,exit,strikes,cooldown,classification,response,rejected) values($1,$2,$3,$4,$5,$6,now())
       on conflict(provider,exit) do update set strikes=excluded.strikes,cooldown=excluded.cooldown,classification=excluded.classification,response=excluded.response,rejected=excluded.rejected`,
      [...args, strikes, cooldown, classification, response],
    );
  }
}

export async function routingRows() {
  const rows = await q(`
    select p.id provider,e.name exit,coalesce(r.mode,'auto') mode,r.strikes,
      case when r.cooldown>now() then r.cooldown end cooldown,r.classification,r.response,r.rejected,
      coalesce(d.domains,'[]') domains
    from routing_providers p
    cross join resources e
    left join routing_exits r on r.provider=p.id and r.exit=e.name
    left join (select provider,jsonb_agg(jsonb_build_object('domain',domain,'hosts',routes) order by domain) domains from routing_domains group by provider) d on d.provider=p.id
    where e.kind='Exit Nodes' and d.domains is not null order by p.id,e.name`);
  return rows.map(({ strikes, ...row }) => ({
    ...row,
    weight: weight(strikes ?? 0),
  }));
}

export function routingStats() {
  return one(`select
    (select count(*)::int from routing_exits where cooldown>now()) cooldowns,
    (select coalesce(sum(reroutes),0)::int from deliveries) reroutes`);
}

export function updateRoute(provider, exit, action) {
  return routingTransaction(async (db) => {
    const { rowCount } = await db.query(
      `insert into routing_exits(provider,exit,mode)
       select p.id,e.name,case when $3='clear' then 'auto' else $3 end
       from routing_providers p cross join resources e where p.id=$1 and e.kind='Exit Nodes' and e.name=$2
       on conflict(provider,exit) do update set
       mode=case when $3='clear' then routing_exits.mode else excluded.mode end,
       cooldown=case when $3='clear' then null else routing_exits.cooldown end`,
      [provider, exit, action],
    );
    if (rowCount)
      await db.query(
        `update deliveries set next_check=null
       where waiting_for in ('Provider cooldown','Provider exclusions')
       and split_part(recipient,'@',2) in (select domain from routing_domains where provider=$1)`,
        [provider],
      );
    return rowCount;
  });
}
