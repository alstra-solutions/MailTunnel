import { publicEncrypt } from "node:crypto";
import { pool, hash, one, find, list, get } from "./db.js";
import { pairingLink } from "./pairing.js";
import { verifyExit, newExit } from "./provision.js";
import { domain, lookup } from "./dns.js";
import { config, receivers, checkListener } from "./bounce.js";
import { health, spfPreview } from "./health.js";
import { authorized } from "./managed.js";
import { dispatch } from "./queue.js";
import { checkExit } from "./blocklist.js";

// Every eligible bounce receiver is probed, not only the exit being activated,
// because each one is published in the bounce MX. Network access is injectable.
export async function preflight(
  node,
  sender,
  { send = dispatch, probe = checkListener, resolve = lookup, listing = checkExit } = {},
) {
  const checks = {};
  const failed = [];
  const cfg = config();
  checks.mode = cfg?.mode === "aligned";
  checks.admin = !!(await get("admin"));
  const domains = await list("Domains");
  checks.domains = domains.length === 1 && domains[0].name === sender;
  checks.signature = await verifyExit(node.name, node.detail, send).then(
    () => true,
    () => false,
  );
  const nodes = cfg ? await receivers(cfg) : [];
  const probes = await Promise.all(
    nodes.map((n) => probe(n, send).catch(() => null)),
  );
  const unready = nodes.filter(
    (n, i) => probes[i]?.signed !== true || probes[i].starttls !== "verified",
  );
  checks.listener =
    nodes.some((n) => n.name === node.name) && unready.length === 0;
  failed.push(...unready.map((n) => "Listener " + n.name));
  checks.senderSPF = (await spfPreview(sender, await authorized(), resolve)).ok;
  if (checks.domains) {
    const records = await health(sender, node, resolve);
    checks.dns = records.length > 0 && records.every((r) => r.ok);
    failed.push(
      ...records.filter((r) => !r.ok).map((r) => r.scope + " " + r.type),
    );
  }
  // Unattended, so an unknown result is refused as well as a listing.
  checks.blocklist = ["clear", "policy"].includes(
    (await listing(node)).status,
  );
  if (!checks.blocklist) failed.push("Blocklist " + node.name);
  checks.failed = failed;
  return checks;
}

// This deployment operation is consumed before evaluating prerequisites. A
// restart, failed check or later manual pause never retries an activation.
export async function activate(value, inspect = preflight) {
  const [id, pair, sender, expires, ...rest] = value.split("/");
  if (rest.length || !/^([a-f0-9]{32})$/.test(id) || domain(sender) !== sender)
    throw Error();
  const { name, ip } = pairingLink("#pair=" + pair) || {};
  await newExit(name, ip);
  const key = "activation-" + hash(id);
  const audit = {
    name,
    ip,
    sender,
    source: "deployment",
    action: "enable only if idle",
    at: new Date(),
    result: "started",
  };
  if (
    !(await one(
      "insert into config(k,v) values($1,$2) on conflict do nothing returning k",
      [key, audit],
    ))
  )
    return (await get(key)).result;
  const db = await pool.connect();
  try {
    await db.query("begin");
    await db.query("set local lock_timeout='5s'");
    await db.query("lock table resources in share row exclusive mode");
    const detail = await find("Exit Nodes", name);
    const valid =
      detail?.ip === ip &&
      detail.paused === true &&
      detail.authorized === true &&
      detail.verified === true;
    const checks = valid ? await inspect({ name, detail }, sender) : {};
    const ready =
      valid &&
      Object.keys(checks).length > 0 &&
      Object.entries(checks).every(([k, v]) =>
        k === "failed" ? v.length === 0 : v === true,
      );
    // Wait out concurrent submissions and claims, then count and update under
    // the same transaction. New admissions serialize after this decision.
    await db.query("lock table deliveries in share row exclusive mode");
    const {
      rows: [counts],
    } =
      await db.query(`select count(*) filter(where state='queued' and due<=now())::int queued,
 count(*) filter(where state='queued' and due>now())::int scheduled,
 count(*) filter(where state='deferred')::int retries,
 count(*) filter(where state='sending')::int inflight,
 count(*) filter(where state='unknown')::int unknown,
 count(*) filter(where state='delayed')::int delayed from deliveries`);
    const now = Date.now();
    const result = !ready
      ? "checks failed"
      : Object.values(counts).some(Boolean)
        ? "pending"
        : !(Number(expires) > now && Number(expires) <= now + 900000)
          ? "expired"
          : "enabled";
    if (result === "enabled") {
      const changed = await db.query(
        "update resources set detail=jsonb_set(detail,'{paused}','false') where kind='Exit Nodes' and name=$1 and detail=$2 returning name",
        [name, detail],
      );
      if (changed.rowCount !== 1) throw Error();
    }
    await db.query("update config set v=$2 where k=$1", [
      key,
      { ...audit, checks, counts, result, at: new Date() },
    ]);
    await db.query("commit");
    return result;
  } catch (e) {
    await db.query("rollback");
    throw e;
  } finally {
    db.release();
  }
}
export async function activationReceipt(value, spki) {
  const [id, pair] = value.split("/");
  const { name, ip } = pairingLink("#pair=" + pair) || {};
  const audit = await get("activation-" + hash(id)),
    node = await find("Exit Nodes", name);
  if (!audit || audit.name !== name || audit.ip !== ip) throw Error();
  const data = {
    result: audit.result,
    counts: audit.counts,
    checks: audit.checks,
    at: audit.at,
    matched: node?.ip === ip,
    paused: node?.paused,
    verified: node?.verified,
    authorized: node?.authorized,
  };
  return publicEncrypt(
    {
      key: Buffer.from(spki, "base64"),
      format: "der",
      type: "spki",
      oaepHash: "sha256",
    },
    Buffer.from(JSON.stringify(data)),
  ).toString("base64");
}
