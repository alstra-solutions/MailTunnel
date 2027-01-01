import { config, bounceDomain } from "./bounce.js";
import { env, find, get, hash, pool } from "./db.js";
import { spfPreview } from "./health.js";
import { authorized, shared, configured } from "./managed.js";
import { sharedValue } from "./spf.js";
import { lookup } from "./dns.js";
import { pairingLink } from "./pairing.js";
try {
  const response = await fetch(
    "http://127.0.0.1:" + (env.PORT || 3000) + "/health",
  );
  if (!response.ok || !(await response.json()).ok) throw Error();
  if (env.PROVISION_PAUSED_EXIT) {
    const [id, pair, action, sender] = env.PROVISION_PAUSED_EXIT.split("/");
    const { name, ip } = pairingLink("#pair=" + pair);
    const audit = await get("provision-" + hash(id));
    const detail = await find("Exit Nodes", name);
    if (
      audit?.name !== name ||
      audit.ip !== ip ||
      detail?.ip !== ip ||
      detail.verified !== true ||
      detail.authorized !== (action === "spf" || action === "managed") ||
      detail.paused !== true
    )
      throw Error();
    if (
      action === "managed" &&
      (!configured() ||
        (await get("managedSPF")) !== true ||
        audit.action !== "enable managed SPF")
    )
      throw Error();
    if (action === "spf") {
      if (
        audit.action !== "authorize paused exit SPF" ||
        !(await find("Domains", sender))
      )
        throw Error();
      const cfg = config();
      const envelope = cfg
        ? bounceDomain(sender, cfg)
        : (await get("Mailbox"))?.address.split("@")[1] || sender;
      const ips = await authorized();
      if (
        !ips.includes(ip) ||
        !(await spfPreview(envelope, ips)).ok ||
        !(await lookup(shared, "TXT", true)).includes(sharedValue(ips))
      )
        throw Error();
    }
  }
} catch {
  process.exitCode = 1;
} finally {
  await pool.end();
}
