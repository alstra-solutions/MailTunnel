import { getDomain } from "tldts";
import ip from "ipaddr.js";

export function classify({ state, code, status, response = "", network }) {
  if (state === "accepted") return "accepted";
  const text = response.toLowerCase();
  if (
    /^[45]\.[12]\./.test(status) ||
    /mailbox (?:is )?full|user unknown|(?:recipient|mailbox|user) (?:address )?(?:does not exist|not found|unavailable)/.test(
      text,
    )
  )
    return "recipient";
  if (
    /^[45]\.(?:6\.|3\.4\b)/.test(status) ||
    /message (?:size|too large|content)|content (?:rejected|rejection|blocked)|message (?:was )?rejected (?:as spam|due to content)/.test(
      text,
    )
  )
    return "content";
  if (
    /\b(?:dmarc|dkim|spf|unauthenticated)\b|sender (?:domain )?authentication/.test(
      text,
    )
  )
    return "authentication";
  if (network === "ECONNREFUSED") return "network";
  if (!(code >= 400 && code < 600)) return "other";
  const source =
    /\b(?:ip(?:v[46])?(?: address)?|asn|autonomous system|sending (?:host|network)|client host)\b|\b(?:\d{1,3}\.){3}\d{1,3}\b|\[[0-9a-f:]+:[0-9a-f:]+\]/.test(
      text,
    );
  if (
    /\b(?:rbl|dnsbl|spamhaus|barracudacentral)\b|blocked using|\bbarracuda\b|\b(?:s3140|tss?0[1-6])\b/.test(
      text,
    )
  )
    return "reputation";
  if (
    source &&
    /\b(?:block(?:ed|list)?|blacklist(?:ed)?|reputation|greylist(?:ed|ing)?|graylist(?:ed|ing)?|rate.limit(?:ed|ing)?|throttl\w*|refused|policy)\b/.test(
      text,
    )
  )
    return "reputation";
  if (
    (code === 421 || /^4\.7\./.test(status)) &&
    /\breputation\b|rate.limit|unusual rate|too many connections|throttl/.test(
      text,
    )
  )
    return "reputation";
  return "other";
}

export function providerAliases(routes) {
  return [
    ...new Set(
      routes.flatMap(({ host, address }) => [
        "domain:" + (getDomain(host, { allowPrivateDomains: true }) || host),
        "host:" + host,
        "ip:" + ip.parse(address).toNormalizedString(),
      ]),
    ),
  ];
}

export function penalty(current, classification, now = Date.now()) {
  const strikes = current?.strikes ?? 0;
  if (classification === "accepted")
    return { strikes: Math.max(0, strikes - 1) };
  const next = Math.min(8, strikes + 1);
  return {
    strikes: next,
    cooldown: new Date(now + 60000 * Math.min(1440, 60 * 2 ** (next - 1))),
  };
}

export const weight = (strikes = 0) => Math.max(1, 8 - strikes);

export function selectRoute(nodes, states, turn, now = Date.now()) {
  const routes = nodes.map((node) => ({ node, ...states.get(node.name) }));
  const enabled = routes.filter((route) => route.mode !== "exclude");
  const available = enabled.filter(
    (route) => !(new Date(route.cooldown) > now),
  );
  const pinned = available.filter((route) => route.mode === "pin");
  const eligible = pinned.length ? pinned : available;
  if (!eligible.length)
    return {
      waiting: enabled.length ? "Provider cooldown" : "Provider exclusions",
      until: enabled.length
        ? new Date(
            Math.min(...enabled.map((route) => +new Date(route.cooldown))),
          )
        : null,
    };
  // Interleave weights so equally weighted exits alternate.
  const slots = [];
  for (let level = 0; level < 8; level++)
    for (const route of eligible)
      if (weight(route.strikes) > level) slots.push(route);
  return {
    node: slots[turn % slots.length].node,
    reason: pinned.length
      ? "Pinned exit"
      : enabled.length > available.length
        ? "Provider cooldown"
        : enabled.length < routes.length
          ? "Provider exclusions"
          : "Weighted rotation",
  };
}
