import { configured, publish, shared } from "./managed.js";
import { sharedValue, spfRecord } from "./spf.js";
import { pairFields, pairingLink } from "./pairing.js";
import { host, smtpHost, env, pool, find, hash } from "./db.js";
import { dispatch } from "./queue.js";
import { exitRecords } from "./health.js";
import { domain, lookup, safe } from "./dns.js";

export async function newExit(name, ip) {
  if (
    !pairFields(name, ip) ||
    !safe(ip) ||
    [host, smtpHost].includes(name) ||
    ip === env.PUBLIC_IP ||
    (await find("Domains", name))
  )
    throw Error();
  return { ip, paused: true, verified: false, authorized: false };
}
export async function verifyExit(name, detail, send = dispatch) {
  const proof = await send({ name, detail }, { probe: true });
  if (proof?.verified !== true || proof.host !== name) throw Error();
}

export async function authorizeExit(name, detail, resolve = lookup) {
  if (
    !detail.verified ||
    !(await exitRecords({ name, detail }, resolve)).every((r) => r.ok)
  )
    throw Error();
  detail.authorized = true;
}
export async function provision(
  value,
  send = dispatch,
  resolve = lookup,
  request = fetch,
) {
  const [id, pair, ...extra] = value.split("/");
  const manage = extra[0] === "managed";
  const grant =
    extra.length === 2 &&
    (extra[0] === "spf" || manage) &&
    domain(extra[1]) === extra[1];
  const action = manage
    ? "enable managed SPF"
    : grant
      ? "authorize paused exit SPF"
      : "verify paused exit";
  if (!/^[a-f0-9]{32}$/.test(id) || (extra.length && !grant)) throw Error();
  const { name, ip } = pairingLink("#pair=" + pair) || {};
  const detail = await newExit(name, ip);
  const key = "provision-" + hash(id);
  const client = await pool.connect();
  const query = (sql, params) =>
    client.query(sql, params).then((r) => r.rows[0]);
  try {
    await query("begin");
    await query("select pg_advisory_xact_lock(917234)");
    if (!(await query("select 1 from config where k='admin'"))) throw Error();
    const audit = await query("select v from config where k=$1", [key]);
    if (manage) {
      if (!configured()) throw Error();
      await query("lock table resources in share row exclusive mode");
    }
    const row = await query(
      "select detail from resources where kind='Exit Nodes' and name=$1 for update",
      [name],
    );
    if (
      row &&
      (row.detail.ip !== ip ||
        row.detail.paused !== true ||
        (!grant && row.detail.authorized !== false))
    )
      throw Error();
    if (
      grant &&
      (!row?.detail.verified || typeof row.detail.authorized !== "boolean")
    )
      throw Error();
    if (
      manage &&
      (!row?.detail.authorized ||
        !(await query(
          "select 1 from resources where kind='Domains' and name=$1",
          [extra[1]],
        )))
    )
      throw Error();
    if (audit) {
      if (audit.v.action !== action || row?.detail.authorized !== grant)
        throw Error();
      if (audit.v.name !== name || audit.v.ip !== ip || !row?.detail.verified)
        throw Error();
    } else {
      const addresses = await resolve(name, "A", true);
      if (addresses.length !== 1 || addresses[0] !== ip) throw Error();
      await verifyExit(name, detail, send);
      if (grant) {
        const existing = { ...row.detail };
        await authorizeExit(name, existing, resolve);
        if (manage) {
          const { rows } = await client.query(
            "select detail from resources where kind='Exit Nodes' and detail->>'verified'='true' and detail->>'authorized'='true'",
          );
          const expected = sharedValue(rows.map((r) => r.detail.ip));
          if (
            !expected ||
            spfRecord(await resolve(shared, "TXT", true)) !== expected
          )
            throw Error();
          await publish(expected, env, request, true);
          await query(
            "insert into config(k,v) values('managedSPF','true') on conflict(k) do update set v=excluded.v",
          );
        } else
          await query(
            "update resources set detail=$2 where kind='Exit Nodes' and name=$1",
            [name, existing],
          );
      } else if (row)
        await query(
          "update resources set detail=detail||'{\"verified\":true}'::jsonb where kind='Exit Nodes' and name=$1",
          [name],
        );
      else
        await query(
          "insert into resources(kind,name,detail) values('Exit Nodes',$1,$2)",
          [name, { ...detail, verified: true }],
        );
      await query("insert into config(k,v) values($1,$2)", [
        key,
        {
          action,
          source: "deployment",
          name,
          ip,
          at: new Date(),
        },
      ]);
    }
    await query("commit");
    const saved = await find("Exit Nodes", name);
    if (
      saved?.ip !== ip ||
      saved.paused !== true ||
      saved.verified !== true ||
      saved.authorized !== grant
    )
      throw Error();
    return audit ? "confirmed" : "verified";
  } catch (error) {
    await query("rollback");
    throw error;
  } finally {
    client.release();
  }
}
