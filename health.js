import { config as bounceConfig, bounceDomain, receivers } from "./bounce.js";
import { domain, lookup, safe } from "./dns.js";
import { host, smtpHost, env, list, find, get, random } from "./db.js";
import { authorized, shared } from "./managed.js";
import {
  emptySPF,
  flattenPolicy,
  planSPF,
  sharedValue,
  spfRecord,
} from "./spf.js";
export const flatten = flattenPolicy;
export async function exitRecords(node, resolve = lookup) {
  let {
    name,
    detail: { ip },
  } = node;
  let records = [];
  for (let [owner, type, value] of [
    [name, "A", ip],
    [ip.split(".").reverse().join(".") + ".in-addr.arpa", "PTR", name],
    [name, "TXT", "v=spf1 ip4:" + ip + " -all"],
  ]) {
    let actual = [],
      ok = false;
    try {
      actual = await resolve(owner, type, true);
      ok =
        type === "A"
          ? actual.length === 1 && actual[0] === ip && safe(ip)
          : type === "TXT"
            ? spfRecord(actual) === value
            : actual.includes(value);
    } catch {}
    records.push({ scope: "Exit", name: owner, type, value, actual, ok });
  }
  return records;
}
export async function spfPreview(name, ips, resolve = lookup) {
  let actual = [];
  try {
    const get = (n, t) => resolve(n, t, true);
    actual = await get(name, "TXT").catch((e) => {
      if (e.message === "NXDOMAIN") return [];
      throw e;
    });
    let plan = await planSPF(actual, ips, shared, get);
    return {
      scope: "Envelope",
      name,
      type: "TXT",
      actual,
      ok: plan.ok,
      choices: [plan.direct, plan.include].filter(Boolean),
      value: [
        plan.ok
          ? "Authorized. No change needed. Alternatives for reference only."
          : "Use a single SPF policy. Preserve unrelated TXT records.",
        plan.complete
          ? "Direct flattening · 0 DNS lookups"
          : "Direct exit IPs · existing mechanisms retained",
        plan.direct,
        plan.include
          ? "Shared include · " +
            (plan.lookups + 1) +
            " total DNS lookups including nested terms"
          : "Shared include unavailable at the ten-lookup limit",
        plan.include,
      ]
        .filter(Boolean)
        .join("\n"),
    };
  } catch (error) {
    let known =
      /^(No verified|Review |Multiple SPF|Duplicate managed|SPF exceeds|Only positive|Missing SPF|Invalid SPF)/.test(
        error.message,
      );
    return {
      scope: "Envelope",
      name,
      type: "TXT",
      actual,
      ok: false,
      value: known ? error.message : "DNS unavailable. No change recommended.",
    };
  }
}
export async function health(sender, node, resolve = lookup) {
  let records = [];
  async function check(
    scope,
    name,
    type,
    value,
    test = (values) => values.includes(value),
  ) {
    let actual = [],
      ok = false;
    try {
      actual = await resolve(name, type, name === shared);
      ok = test(actual);
    } catch {}
    records.push({ scope, name, type, value, actual, ok });
  }
  let ips = await authorized();
  if (!sender) {
    for (let name of [host, smtpHost])
      await check(
        "Service",
        name,
        "A",
        env.PUBLIC_IP || "Set PUBLIC_IP to check IPv4",
      );
    let policy = sharedValue(ips);
    await check(
      "Shared SPF · optional",
      shared,
      "TXT",
      policy || emptySPF,
      (a) => !!policy && spfRecord(a) === policy,
    );
  }
  for (let item of node ? [node] : await list("Exit Nodes"))
    records.push(...(await exitRecords(item, resolve)));
  let domains = sender
    ? [{ name: sender, detail: await find("Domains", sender) }]
    : await list("Domains");
  let mailbox = (await get("Mailbox"))?.address.split("@")[1];
  let envelopes = mailbox ? [mailbox] : domains.map((d) => d.name);
  const cfg = bounceConfig();
  if (cfg) {
    envelopes = [...new Set(domains.map((d) => bounceDomain(d.name, cfg)))];
    if (cfg.shared && !envelopes.length) envelopes.push(cfg.shared);
    const targets = await receivers(cfg);
    for (const name of envelopes) {
      records.push(...(await bounceRecords(name, targets, resolve)));
    }
  }
  for (let name of envelopes)
    records.push(await spfPreview(name, ips, resolve));
  for (let { name, detail } of domains) {
    if (!sender && !node && !envelopes.includes(name))
      records.push({
        ...(await spfPreview(name, ips, resolve)),
        scope: "Sender SPF",
      });
    await check(
      "Sender",
      "mt._domainkey." + name,
      "TXT",
      "v=DKIM1; k=rsa; p=" + detail.public,
    );
    await check(
      "Sender",
      "_dmarc." + name,
      "TXT",
      "v=DMARC1; p=none",
      (a) =>
        a.filter((x) => /^v=DMARC1;/i.test(x)).length === 1 &&
        a.some((x) => /^v=DMARC1;\s*p=(none|quarantine|reject)(;|$)/i.test(x)),
    );
  }
  return records;
}

export async function bounceRecords(name, targets, resolve = lookup) {
  const records = [];
  const sibling =
    "check-" + random(8) + "." + name.split(".").slice(1).join(".");
  async function read(owner, type) {
    try {
      return await resolve(owner, type, true);
    } catch (e) {
      return e.message === "NXDOMAIN" ? [] : null;
    }
  }
  const [aliases, wildcard, mx] = await Promise.all([
    read(name, "CNAME"),
    read(sibling, "CNAME"),
    read(name, "MX"),
  ]);
  const parked = aliases?.some((a) => wildcard?.includes(a));
  records.push({
    name,
    type: "CNAME",
    scope: "Bounce alias",
    actual: aliases || [],
    ok: aliases?.length === 0,
    value: parked
      ? "Wildcard or parking alias detected. Create explicit MX and TXT here. Remove only a conflicting alias at this exact name."
      : "No CNAME may coexist with the bounce MX and SPF.",
  });
  const valid =
    targets.length > 0 &&
    mx?.length === targets.length &&
    targets.every((t) => mx.some((r) => r.exchange === t.name));
  records.push({
    name,
    type: "MX",
    scope: "Bounce receiver",
    actual: (mx || []).map((x) => x.preference + " " + x.exchange),
    ok: !!valid,
    value:
      targets.map((t) => "10 " + t.name).join("\n") ||
      "Verify an exit and configure its receiver first.",
  });
  for (const t of targets) {
    const [a, cname, aaaa] = await Promise.all(
      ["A", "CNAME", "AAAA"].map((type) => read(t.name, type)),
    );
    records.push({
      name: t.name,
      type: "A",
      scope: "Direct IPv4 MX target",
      actual: [...(a || []), ...(cname || []), ...(aaaa || [])],
      value: t.detail.ip,
      ok:
        a?.length === 1 &&
        a[0] === t.detail.ip &&
        cname?.length === 0 &&
        aaaa?.length === 0,
    });
  }
  return records;
}

// Discover the actual delegation, including hosted subzones and private suffixes.
export async function zones(records, resolve = lookup) {
  const cache = new Map();
  async function zone(name) {
    if (!name.includes(".")) return null;
    if (!cache.has(name))
      cache.set(
        name,
        (async () => {
          try {
            if ((await resolve(name, "SOA", true)).length) return name;
          } catch (e) {
            if (e.message !== "NXDOMAIN") return null;
          }
          return zone(name.slice(name.indexOf(".") + 1));
        })(),
      );
    return cache.get(name);
  }
  return Promise.all(
    records.map(async (r) => {
      const reverse = r.type === "PTR";
      const owner = reverse ? null : await zone(r.name);
      return {
        ...r,
        zone: reverse ? "Reverse DNS · IP provider" : owner,
        relative: reverse
          ? null
          : owner === r.name
            ? "@"
            : owner
              ? r.name.slice(0, -owner.length - 1)
              : null,
      };
    }),
  );
}
