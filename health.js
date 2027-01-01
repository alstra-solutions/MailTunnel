import { domain, lookup, safe } from "./dns.js";
import { host, smtpHost, env, list, find } from "./db.js";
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
      actual = await lookup(name, type);
      ok = test(actual);
    } catch {}
    records.push({ scope, name, type, value, actual, ok });
  }
  if (!sender) {
    for (let name of [host, smtpHost])
      await check("Service", name, "A", env.PUBLIC_IP || "Public IPv4");
  }
  let nodes = node ? [node] : await list("Exit Nodes");
  for (let {
    name,
    detail: { ip },
  } of nodes) {
    await check(
      "Exit",
      name,
      "A",
      ip,
      (a) => a.length === 1 && a[0] === ip && safe(ip),
    );
    await check(
      "Exit",
      ip.split(".").reverse().join(".") + ".in-addr.arpa",
      "PTR",
      name,
    );
    await check("Exit", name, "TXT", "v=spf1 ip4:" + ip + " -all");
  }
  let ips = nodes.map((n) => n.detail.ip);
  for (let { name, detail } of sender
    ? [{ name: sender, detail: await find("Domains", sender) }]
    : await list("Domains")) {
    let spf = "v=spf1 " + ips.map((x) => "ip4:" + x).join(" ") + " -all";
    await check(
      "Sender",
      name,
      "TXT",
      spf,
      (a) =>
        a.filter((x) => /^v=spf1 /i.test(x)).length === 1 &&
        a.some(
          (x) =>
            /^v=spf1 .* -all$/.test(x) &&
            ips.length &&
            ips.every((i) => x.split(" ").includes("ip4:" + i)),
        ),
    );
    await check(
      "Sender",
      "mt._domainkey." + name,
      "TXT",
      "v=DKIM1; k=rsa; p=" + detail.public,
    );
    await check("Sender", "_dmarc." + name, "TXT", "v=DMARC1; p=none", (a) =>
      a.some((x) => /^v=DMARC1;\s*p=(none|quarantine|reject)(;|$)/i.test(x)),
    );
  }
  return records;
}
export async function flatten(name, budget = { left: 10 }) {
  if (--budget.left < 0) throw Error();
  let rows = (await lookup(domain(name), "TXT")).filter((x) =>
    x.startsWith("v=spf1 "),
  );
  if (rows.length !== 1) throw Error();
  let parts = rows[0].split(/\s+/).slice(1);
  if (parts.pop() !== "-all") throw Error();
  let result = [];
  for (let part of parts) {
    if (part.startsWith("include:"))
      result.push(...(await flatten(part.slice(8), budget)));
    else if (/^ip[46]:[a-f0-9.:/]+$/i.test(part)) result.push(part);
    else throw Error();
  }
  return [...new Set(result)];
}
