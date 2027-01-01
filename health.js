import { domain, lookup, safe } from "./dns.js";
import { host, smtpHost, env, list, find, get } from "./db.js";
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
export async function spfPreview(name, ips) {
  let actual = [];
  try {
    const get = (n, t) => lookup(n, t, true);
    actual = await get(name, "TXT");
    let plan = await planSPF(actual, ips, shared, get);
    return {
      scope: "Envelope",
      name,
      type: "TXT",
      actual,
      ok: plan.ok,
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
export async function health(sender, node) {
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
      actual = await lookup(name, type, name === shared);
      ok = test(actual);
    } catch {}
    records.push({ scope, name, type, value, actual, ok });
  }
  let ips = await authorized();
  if (!sender) {
    for (let name of [host, smtpHost])
      await check("Service", name, "A", env.PUBLIC_IP || "Public IPv4");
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
    records.push(...(await exitRecords(item)));
  let domains = sender
    ? [{ name: sender, detail: await find("Domains", sender) }]
    : await list("Domains");
  let mailbox = (await get("Mailbox"))?.address.split("@")[1];
  let envelopes = mailbox ? [mailbox] : domains.map((d) => d.name);
  for (let name of envelopes) records.push(await spfPreview(name, ips));
  for (let { name, detail } of domains) {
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
