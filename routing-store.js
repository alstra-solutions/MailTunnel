import { pool, q, one } from "./db.js";
import { blockScopes, penalty, providerAliases, weight } from "./routing.js";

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
        `insert into routing_exits(provider,exit,strikes,cooldown,classification,response,rejected,mode,rate_until) select $1,exit,strikes,cooldown,classification,response,rejected,mode,rate_until from routing_exits where provider=$2
         on conflict(provider,exit) do update set
         strikes=greatest(routing_exits.strikes,excluded.strikes),cooldown=greatest(routing_exits.cooldown,excluded.cooldown),
         rate_until=greatest(routing_exits.rate_until,excluded.rate_until),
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
      await db.query(
        `insert into routing_blocks(target,scope,value,strikes,cooldown,probe_after) select target,scope,$1,strikes,cooldown,probe_after from routing_blocks where scope='provider' and value=$2
         on conflict(target,scope,value) do update set strikes=greatest(routing_blocks.strikes,excluded.strikes),cooldown=greatest(routing_blocks.cooldown,excluded.cooldown),probe_after=greatest(routing_blocks.probe_after,excluded.probe_after)`,
        [provider, other.provider],
      );
      await db.query(
        "delete from routing_blocks where scope='provider' and value=$1",
        [other.provider],
      );
      await db.query(
        "update routing_attempts set provider=$1 where provider=$2 and attempted>now()-interval '30 minutes'",
        [provider, other.provider],
      );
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

export async function routeStates(routing, domain, nodes) {
  const targets = nodes.flatMap(({ name, network }) => [
    "exit:" + name,
    "network:" + network,
  ]);
  const blocks = await q(
    `select * from routing_blocks where target=any($1)
    and ((scope='provider' and value=$2) or (scope='domain' and value=$3) or scope='global')`,
    [targets, routing.provider, domain],
  );
  const states = new Map();
  for (const { name, network } of nodes) {
    const state = routing.states.get(name) || {};
    const matching = blocks.filter(
      ({ target }) =>
        target === "exit:" + name || target === "network:" + network,
    );
    const until = Math.max(
      0,
      +(state.cooldown || 0),
      ...matching.map((row) =>
        Math.max(+row.cooldown, +(row.probe_after || 0)),
      ),
    );
    states.set(name, {
      ...state,
      cooldown: until,
      rateUntil: +(state.rate_until || 0),
      probe: matching.length > 0 && until <= Date.now(),
    });
  }
  return states;
}

export function reserveProbe(db, node, domain, provider) {
  return db.query(
    `update routing_blocks set probe_after=now()+interval '5 minutes'
    where target=any($1) and cooldown<=now() and (probe_after is null or probe_after<=now())
    and ((scope='provider' and value=$2) or (scope='domain' and value=$3) or scope='global')`,
    [["exit:" + node.name, "network:" + node.network], provider, domain],
  );
}

export async function recordRoute(
  db,
  {
    domain,
    exit,
    network,
    classification,
    response,
    customer,
    sender,
    relay,
    ref,
  },
) {
  const {
    rows: [mapping],
  } = await db.query("select provider from routing_domains where domain=$1", [
    domain,
  ]);
  if (!mapping) return false;
  const { provider } = mapping;
  if (classification === "ACCEPTED") {
    if (!relay) {
      await db.query(
        "update routing_exits set strikes=greatest(0,strikes-1) where provider=$1 and exit=$2 and strikes>0",
        [provider, exit],
      );
      await db.query(
        `delete from routing_blocks where target=any($1) and cooldown<=now()
        and ((scope='provider' and value=$2) or (scope='domain' and value=$3) or scope='global')`,
        [["exit:" + exit, "network:" + network], provider, domain],
      );
    }
    return false;
  }
  if (classification === "CONTENT_OR_AUTH" && customer)
    await db.query(
      `insert into routing_customers(customer,sender,strikes) values($1,$2,1)
      on conflict(customer) do update set strikes=routing_customers.strikes+1,sender=excluded.sender`,
      [customer, sender],
    );
  if (
    relay ||
    !["IP_BLOCK", "NETWORK_BLOCK", "RATE_LIMIT"].includes(classification)
  )
    return false;
  await db.query(
    `insert into routing_exits(provider,exit,strikes,classification,response,rejected) values($1,$2,1,$3,$4,now())
    on conflict(provider,exit) do update set strikes=least(8,routing_exits.strikes+1),classification=excluded.classification,
    response=excluded.response,rejected=excluded.rejected`,
    [provider, exit, classification, response],
  );
  if (classification === "RATE_LIMIT") {
    await db.query(
      `update routing_exits set rate_until=now()+interval '5 minutes'
      where provider=$1 and exit=$2`,
      [provider, exit],
    );
    return false;
  }

  await db.query(
    "delete from routing_attempts where attempted<now()-interval '25 hours'",
  );
  await db.query(
    "insert into routing_attempts(exit,provider,domain,customer,classification) values($1,$2,$3,$4,$5)",
    [exit, provider, domain, customer, classification],
  );
  const {
    rows: [{ domains }],
  } = await db.query(
    `select count(distinct domain)::int domains from routing_attempts where exit=$1 and provider=$2
      and classification='IP_BLOCK' and attempted>now()-interval '30 minutes'`,
    [exit, provider],
  );
  const target =
    classification === "NETWORK_BLOCK" ? "network:" + network : "exit:" + exit;
  const scopes = new Set(blockScopes(response, classification, domains));
  const { rows: prior } = await db.query(
    `select scope,value from routing_blocks where target=$1 and cooldown<=now()
      and ((scope='provider' and value=$2) or (scope='domain' and value=$3) or scope='global')`,
    [target, provider, domain],
  );
  for (const { scope } of prior) scopes.add(scope);
  for (const scope of scopes) {
    const value =
      scope === "provider" ? provider : scope === "domain" ? domain : "";
    const {
      rows: [current],
    } = await db.query(
      "select strikes from routing_blocks where target=$1 and scope=$2 and value=$3",
      [target, scope, value],
    );
    const { strikes, cooldown } = penalty(current);
    await db.query(
      `insert into routing_blocks(target,scope,value,strikes,cooldown) values($1,$2,$3,$4,$5)
      on conflict(target,scope,value) do update set strikes=excluded.strikes,cooldown=excluded.cooldown,probe_after=null`,
      [target, scope, value, strikes, cooldown],
    );
  }

  if (!customer) return false;
  const {
    rows: [{ blocked }],
  } = await db.query(
    `select count(distinct exit)::int blocked from routing_attempts
    where customer=$1 and attempted>greatest(now()-interval '24 hours',
      (select resumed from routing_customers where customer=$1))`,
    [customer],
  );
  if (blocked < 3) return false;
  const { rowCount: newlyPaused } = await db.query(
    `insert into routing_customers(customer,sender,paused) values($1,$2,now())
    on conflict(customer) do update set paused=now(),sender=excluded.sender where routing_customers.paused is null`,
    [customer, sender],
  );
  if (newlyPaused)
    await db.query(
      `insert into notifications(hook,event)
    select h.id,jsonb_build_object('domain_id',d.id,'event_type','routing_customer_paused','inserted_at',now(),
      'event_time',floor(extract(epoch from now())),'message_reference_id',$3::text,'message_id',$3::text,
      'event_data',jsonb_build_object('customer',$1::text,'sender',$2::text))
    from resources h join resources d on d.kind='Domains' and d.name=split_part($2::text,'@',2)
    where h.kind='Webhooks' and h.detail->'event_types' ? 'routing_customer_paused'
    and (h.detail->'domains'='[]'::jsonb or h.detail->'domains' @> jsonb_build_array(d.id))`,
      [customer, sender, ref],
    );
  return true;
}

export async function routingRows() {
  const rows = await q(`
    select p.id provider,e.name exit,coalesce(r.mode,'auto') mode,r.strikes,
      greatest(case when r.cooldown>now() then r.cooldown end,b.cooldown) cooldown,
      coalesce(b.blocks,'[]') blocks,coalesce(e.detail->>'routingNetwork',n.network) network,
      r.classification,r.response,r.rejected,coalesce(d.domains,'[]') domains
    from routing_providers p
    cross join resources e
    left join routing_networks n on n.exit=e.name and n.ip=e.detail->>'ip'
    left join routing_exits r on r.provider=p.id and r.exit=e.name
    left join (select provider,jsonb_agg(jsonb_build_object('domain',domain,'hosts',routes) order by domain) domains from routing_domains group by provider) d on d.provider=p.id
    left join lateral (
      select max(cooldown) cooldown,jsonb_agg(jsonb_build_object('scope',scope,'value',value,'target',target,'until',cooldown)) blocks
      from routing_blocks b where b.cooldown>now()
      and b.target in ('exit:'||e.name,'network:'||coalesce(e.detail->>'routingNetwork',n.network))
      and (b.scope='global' or (b.scope='provider' and b.value=p.id) or
      (b.scope='domain' and exists(select from routing_domains where domain=b.value and provider=p.id)))
    ) b on true
    where e.kind='Exit Nodes' and d.domains is not null order by p.id,e.name`);
  return rows.map(({ strikes, ...row }) => ({
    ...row,
    weight: weight(strikes ?? 0),
  }));
}

export function routingStats() {
  return one(`select
    (select count(*)::int from routing_blocks where cooldown>now()) cooldowns,
    (select coalesce(sum(reroutes),0)::int from deliveries) reroutes`);
}

export const pausedCustomer = (customer) =>
  one(
    "select paused from routing_customers where customer=$1 and paused is not null",
    [customer],
  );
export const pausedCustomers = () =>
  q(
    "select customer,sender,paused from routing_customers where paused is not null order by paused desc",
  );

export function resumeCustomer(customer) {
  return routingTransaction(async (db) => {
    await db.query(
      "update routing_customers set paused=null,strikes=0,resumed=now() where customer=$1",
      [customer],
    );
    await db.query(
      `update deliveries d set next_check=null from messages m where m.ref=d.ref
      and d.waiting_for='Credential paused' and m.routing_customer=$1`,
      [customer],
    );
  });
}

export function updateRoute(provider, exit, action, block) {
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
    if (rowCount && action === "clear") {
      const {
        rows: [node],
      } = await db.query(
        `select coalesce(e.detail->>'routingNetwork',n.network) network
        from resources e left join routing_networks n on n.exit=e.name and n.ip=e.detail->>'ip'
        where e.kind='Exit Nodes' and e.name=$1`,
        [exit],
      );
      if (block)
        await db.query(
          `delete from routing_blocks where target=any($1) and scope=$2 and value=$3 and target=$5
          and ($2='global' or ($2='provider' and value=$4) or
          ($2='domain' and exists(select from routing_domains where domain=$3 and provider=$4)))`,
          [
            ["exit:" + exit, "network:" + node.network],
            block.scope,
            block.value,
            provider,
            block.target,
          ],
        );
      else
        await db.query(
          `delete from routing_blocks where target=$1 and (scope='provider' and value=$2 or
        scope='domain' and exists(select from routing_domains where domain=value and provider=$2))`,
          ["exit:" + exit, provider],
        );
    }
    if (rowCount)
      await db.query(
        `update deliveries set next_check=null
      where waiting_for in ('Provider cooldown','Provider exclusions','Pinned exit unavailable','No untried network')
      and split_part(recipient,'@',2) in (select domain from routing_domains where provider=$1)`,
        [provider],
      );
    return rowCount;
  });
}
