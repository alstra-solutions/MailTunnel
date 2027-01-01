import { q, one, get, list } from "./db.js";
import { checkAddress, removal } from "./spamhaus.js";
import { routingTransaction } from "./routing-store.js";

const running = new Map();

export const waiting = "Exits blocklisted";

async function lookupExit(node) {
  return checkAddress(node.detail.ip, { key: await get("SpamhausKey") });
}

function notifyAdmin(db, type, data) {
  return db.query(
    `insert into notifications(hook,event)
     select id,jsonb_build_object('event_type',$1::text,'inserted_at',now(),
      'event_time',floor(extract(epoch from now())),'event_data',$2::jsonb)
     from resources where kind='Webhooks' and detail->'event_types' ? $1`,
    [type, JSON.stringify(data)],
  );
}

// Held mail is looked at again at once when an exit becomes usable.
function release(db) {
  return db.query(
    `update deliveries set next_check=null where state in ('queued','deferred')
     and waiting_for in ($1,'Pinned exit unavailable','No untried network')`,
    [waiting],
  );
}

async function save({ name, detail: { ip } }, result) {
  return routingTransaction(async (db) => {
    const {
      rows: [stored],
    } = await db.query("select * from exit_blocklists where exit=$1", [name]);
    const before = stored?.ip === ip ? stored : null;
    const known = result.status !== "unknown";
    // A failed check proves nothing, so the last confirmed answer stays.
    const listed = known ? result.status === "listed" : !!before?.listed;
    await db.query(
      `insert into exit_blocklists(exit,ip,status,listed,lists,refs,error,checked,confirmed,override)
       values($1,$2,$3,$4,$5,$6,$7,now(),$8,$9)
       on conflict(exit) do update set ip=excluded.ip,status=excluded.status,listed=excluded.listed,
       lists=excluded.lists,refs=excluded.refs,error=excluded.error,checked=excluded.checked,
       confirmed=excluded.confirmed,override=excluded.override`,
      [
        name,
        ip,
        result.status,
        listed,
        JSON.stringify(known ? result.lists : before?.lists || []),
        JSON.stringify(known ? result.references : before?.refs || []),
        result.error || null,
        known ? new Date() : before?.confirmed || null,
        // An override covers one listing. A later listing needs a new decision.
        listed ? before?.override || null : null,
      ],
    );
    if (listed && !before?.listed)
      await notifyAdmin(db, "exit_blocklisted", {
        exit: name,
        ip,
        lists: result.lists,
        references: result.references,
      });
    if (!listed && stored?.listed) await release(db);
    return { ...result, listed };
  });
}

export function checkExit(node, check = lookupExit) {
  const id = node.name + " " + node.detail.ip;
  if (!running.has(id))
    running.set(
      id,
      (async () => save(node, await check(node)))().finally(() =>
        running.delete(id),
      ),
    );
  return running.get(id);
}

// Names of exits that must not deliver. An exit never checked at its current
// address is checked first, so a restart cannot send through a listed one.
export async function skippedExits(nodes, check) {
  const read = () =>
    q("select * from exit_blocklists where exit=any($1)", [
      nodes.map(({ name }) => name),
    ]);
  const current = (rows, { name, detail }) =>
    rows.find((row) => row.exit === name && row.ip === detail.ip);
  let rows = await read();
  const unchecked = nodes.filter((node) => !current(rows, node));
  if (unchecked.length) {
    await Promise.all(unchecked.map((node) => checkExit(node, check)));
    rows = await read();
  }
  return new Set(
    nodes
      .filter((node) => {
        const row = current(rows, node);
        return row?.listed && !row.override;
      })
      .map(({ name }) => name),
  );
}

// One alert for each period without a clean exit, not one for each message.
export function alertHeld() {
  return routingTransaction(async (db) => {
    const { rowCount } = await db.query(
      "insert into config values('BlocklistHold',to_jsonb(now())) on conflict do nothing",
    );
    if (rowCount)
      await notifyAdmin(db, "delivery_held_blocklist", {
        reason: "Every enabled exit is on a blocklist",
      });
  });
}

const enabled = ({ detail }) =>
  detail.paused === false && detail.verified && detail.authorized;

export async function blocklistStatus() {
  const nodes = await list("Exit Nodes");
  const rows = await q("select * from exit_blocklists");
  const exits = nodes.map((node) => {
    const row = rows.find(
      ({ exit, ip }) => exit === node.name && ip === node.detail.ip,
    );
    return {
      exit: node.name,
      ip: node.detail.ip,
      enabled: !!enabled(node),
      status: row?.status || "unknown",
      listed: !!row?.listed,
      skipped: !!row?.listed && !row.override,
      lists: row?.lists || [],
      references: row?.refs || [],
      error: row ? row.error : "Not checked yet",
      checked: row?.checked || null,
      confirmed: row?.confirmed || null,
      override: row?.override || null,
      removal: removal(row?.lists || []),
    };
  });
  const active = exits.filter((exit) => exit.enabled);
  return {
    exits,
    held: active.length > 0 && active.every((exit) => exit.skipped),
    key: !!(await get("SpamhausKey")),
  };
}

// Hourly, or after ten minutes when the last check gave no answer.
export async function checkDue(check) {
  const nodes = await list("Exit Nodes");
  const fresh = await q(
    `select exit,ip from exit_blocklists where checked>now()-
      case when status='unknown' then interval '10 minutes' else interval '1 hour' end`,
  );
  for (const node of nodes)
    if (
      !fresh.some(
        ({ exit, ip }) => exit === node.name && ip === node.detail.ip,
      )
    )
      await checkExit(node, check);
  if (!(await blocklistStatus()).held)
    await q("delete from config where k='BlocklistHold'");
}

export async function checkNow(name, check) {
  const node = (await list("Exit Nodes")).find((item) => item.name === name);
  if (!node) return false;
  const recent = await one(
    "select 1 from exit_blocklists where exit=$1 and ip=$2 and checked>now()-interval '1 minute'",
    [name, node.detail.ip],
  );
  if (!recent) await checkExit(node, check);
  return true;
}

export function setOverride(name, enable) {
  return routingTransaction(async (db) => {
    const { rowCount } = await db.query(
      `update exit_blocklists b set override=case when $2 then now() end from resources r
       where b.exit=$1 and b.listed and r.kind='Exit Nodes' and r.name=b.exit and r.detail->>'ip'=b.ip`,
      [name, enable],
    );
    if (rowCount && enable) await release(db);
    return rowCount > 0;
  });
}

const words = {
  clear: "Not listed",
  policy: "Policy listing only",
  listed: "Listed",
  unknown: "Unknown",
};

// Shown on DNS Health. Kept out of health(), whose records gate every delivery.
export async function blocklistRecords() {
  return (await blocklistStatus()).exits.map((exit) => ({
    scope: "Exit blocklist",
    name: exit.exit,
    type: "DNSBL",
    ok: ["clear", "policy"].includes(exit.status) && !exit.listed,
    label: words[exit.status],
    value: [
      exit.skipped
        ? "This exit is skipped for outgoing delivery until a later check shows it is not listed. SMTP submission through it still works."
        : exit.listed
          ? "An administrator chose to keep delivering through this listed exit."
          : "",
      exit.status === "unknown"
        ? "The last check gave no usable answer, so the listing status is unknown. " +
          exit.error
        : "",
      ...exit.removal,
    ]
      .filter(Boolean)
      .join(" "),
    actual: [
      "Spamhaus " + (exit.lists.join(", ") || "ZEN") + " · " + exit.ip,
      ...exit.references.map(({ reference, url }) =>
        [reference, url].filter(Boolean).join(" "),
      ),
      exit.checked
        ? "Last check " + new Date(exit.checked).toISOString()
        : "Not checked yet",
    ],
  }));
}
