import { publicEncrypt } from "node:crypto";
import { one, list } from "./db.js";
import { health, spfPreview } from "./health.js";
import { authorized } from "./managed.js";
import { config, receivers, checkListener } from "./bounce.js";
import { dispatch } from "./queue.js";
export async function queueCounts() {
  return one(`select count(*)::int total,
 count(*) filter(where state='queued' and due<=now())::int queued,
 count(*) filter(where state='queued' and due>now())::int scheduled,
 count(*) filter(where state='deferred')::int retries,
 count(*) filter(where state='sending')::int inflight,
 count(*) filter(where state='unknown')::int unknown,
 count(*) filter(where state='delayed')::int delayed from deliveries`);
}
// Only the deployer holding the matching offline private key can read this
// aggregate. There is no remote input or operation that changes state.
export async function review(key) {
  const cfg = config(),
    nodes = await receivers(cfg),
    domains = await list("Domains");
  const checks = [];
  for (const node of nodes) {
    const probe = await checkListener(node, dispatch);
    checks.push({
      paused: node.detail.paused,
      authorized: node.detail.authorized,
      ...probe,
    });
  }
  const senders = [];
  for (const sender of domains) {
    const records = await health(sender.name);
    const identity = await one(
      "select count(*)::int n from resources where kind='Identities' and split_part(name,'@',2)=$1",
      [sender.name],
    );
    const root = await spfPreview(sender.name, await authorized());
    senders.push({
      domain: sender.name,
      identities: identity.n,
      root: root.ok,
      checks: records.map((r) => [r.scope, r.type, r.ok]),
    });
  }
  const raw = Buffer.from(
    JSON.stringify({
      checks,
      senders,
      counts: await queueCounts(),
      at: new Date(),
    }),
  );
  const blocks = [];
  for (let i = 0; i < raw.length; i += 180)
    blocks.push(
      publicEncrypt(
        {
          key: Buffer.from(key, "base64"),
          format: "der",
          type: "spki",
          oaepHash: "sha256",
        },
        raw.subarray(i, i + 180),
      ).toString("base64"),
    );
  return blocks;
}
