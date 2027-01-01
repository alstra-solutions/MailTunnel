import { getDomain } from "tldts";
import ip from "ipaddr.js";

const blocklist =
  /\b(?:rbl|dnsbl|spamhaus|barracudacentral)\b|blocked using|\bbarracuda\b/;

export function classify({
  state,
  code,
  status = "",
  response = "",
  network,
  lostAfterData,
}) {
  if (state === "accepted") return "ACCEPTED";
  if (lostAfterData) return "LOST_AFTER_DATA";
  const text = response.toLowerCase();
  const permanent = code >= 500 && code < 600;
  const temporary = code >= 400 && code < 500;
  if (
    permanent &&
    (status === "5.1.1" ||
      /\buser unknown\b|(?:recipient|mailbox|user|email account) (?:address )?(?:does not exist|not found)/.test(
        text,
      ))
  )
    return "UNKNOWN_USER";
  if (
    /^[45]\.[12]\./.test(status) ||
    /mailbox (?:is )?full|over quota/.test(text)
  )
    return permanent ? "RECIPIENT_FAILURE" : "OTHER_TEMPORARY";
  if (
    /^[45]\.(?:6\.|3\.4\b)/.test(status) ||
    /message (?:size|too large|content)|content (?:rejected|rejection|blocked)|message (?:was )?rejected (?:as spam|due to content)|\b(?:dmarc|dkim|spf|unauthenticated)\b|sender (?:domain )?authentication|(?:sender|domain) reputation|ptr record|not using a tls connection|detected as spam/.test(
      text,
    )
  )
    return temporary ? "OTHER_TEMPORARY" : "CONTENT_OR_AUTH";
  const source =
    /\b(?:ip(?:v[46])?(?: address)?|asn|autonomous system|sending (?:host|network)|client host)\b|\b(?:\d{1,3}\.){3}\d{1,3}\b|\[[0-9a-f:]+:[0-9a-f:]+\]/.test(
      text,
    );
  if (
    temporary &&
    (source || /^4\.7\./.test(status)) &&
    /gr[ea]ylist/.test(text)
  )
    return "GREYLIST";
  if (
    (code === 421 || /^4\.7\./.test(status)) &&
    /rate.limit|unusual rate|too many connections|throttl|unexpected volume/.test(
      text,
    )
  )
    return "RATE_LIMIT";
  if (network === "ECONNREFUSED") return "OTHER_TEMPORARY";
  if (permanent || temporary) {
    if (
      /\b(?:asn|as\d{2,10}|autonomous system|ip (?:range|block|prefix))\b|part of (?:your|their) network|\bs3140\b/.test(
        text,
      ) &&
      /block|reputation|reject|refus|deny|denied|s3140/.test(text)
    )
      return "NETWORK_BLOCK";
    if (
      blocklist.test(text) ||
      (source &&
        /block|blacklist|reputation|refused|policy|denied|unusual rate of unsolicited/.test(
          text,
        ))
    )
      return "IP_BLOCK";
  }
  if (permanent || state === "failed") return "UNCLEAR_5XX";
  if (state === "unknown" && lostAfterData !== false) return "LOST_AFTER_DATA";
  return "OTHER_TEMPORARY";
}

export function blockScopes(
  response = "",
  classification,
  distinctDomains = 1,
) {
  const text = response.toLowerCase();
  if (classification === "NETWORK_BLOCK") return ["provider"];
  if (classification !== "IP_BLOCK") return [];
  const scopes = ["domain"];
  if (
    distinctDomains >= 2 ||
    /provider.wide|network.wide|all (?:our|of our) (?:mx|servers)|google(?:'s)? (?:ip )?reputation|globally blocked by/.test(
      text,
    )
  )
    scopes.push("provider");
  if (
    /\b(?:spamhaus|barracudacentral|barracuda reputation block list)\b/.test(
      text,
    )
  )
    scopes.push("global");
  return scopes;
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

export function penalty(current, now = Date.now()) {
  const strikes = Math.min(4, (current?.strikes ?? 0) + 1);
  return {
    strikes,
    cooldown: new Date(now + 3600000 * [1, 4, 12, 24][strikes - 1]),
  };
}

export const weight = (strikes = 0) => Math.max(1, 8 - strikes);

export function selectRoute(
  nodes,
  states,
  turn,
  now = Date.now(),
  message = {},
) {
  const routes = nodes.map((node) => ({ node, ...states.get(node.name) }));
  const enabled = routes.filter((route) => route.mode !== "exclude");
  const pinnedExit = message.pinned_exit;
  const tried = message.tried_exits || [];
  const triedNetworks = message.tried_networks || [];
  const untried = pinnedExit
    ? enabled.filter(
        ({ node }) =>
          node.name === pinnedExit &&
          (!message.pinned_ip || node.detail?.ip === message.pinned_ip),
      )
    : enabled.filter(
        ({ node }) =>
          !tried.includes(node.name) && !triedNetworks.includes(node.network),
      );
  if (!pinnedExit && (tried.length >= 3 || (!untried.length && enabled.length)))
    return { fallback: true, waiting: "No untried network" };
  const releaseAt = (route) =>
    Math.max(0, +(route.cooldown || 0), route.rateUntil || 0);
  const available = untried.filter((route) => releaseAt(route) <= now);
  if (!available.length)
    return {
      waiting: !untried.length
        ? pinnedExit
          ? "Pinned exit unavailable"
          : "Provider exclusions"
        : untried.some((route) => new Date(route.cooldown) > now)
          ? "Provider cooldown"
          : "Provider rate limit",
      until: untried.length
        ? new Date(Math.min(...untried.map(releaseAt)))
        : null,
    };
  if (pinnedExit)
    return {
      node: available[0].node,
      reason: message.pin_reason || "Pinned retry",
    };
  const pinned = available.filter((route) => route.mode === "pin");
  const probes = (pinned.length ? pinned : available).filter(
    (route) => route.probe,
  );
  if (probes.length)
    return {
      node: probes[turn % probes.length].node,
      reason: "Cooldown recovery probe",
    };
  const eligible = pinned.length ? pinned : available;
  const slots = [];
  for (let level = 0; level < 8; level++)
    for (const route of eligible)
      if (weight(route.strikes) > level) slots.push(route);
  return {
    node: slots[turn % slots.length].node,
    reason: pinned.length
      ? "Pinned exit"
      : tried.length
        ? "Alternate network"
        : untried.length > available.length
          ? "Provider cooldown"
          : enabled.length < routes.length
            ? "Provider exclusions"
            : "Weighted rotation",
  };
}

export function retryTransition(message, classification, node, network) {
  if (classification === "ACCEPTED") return { state: "accepted" };
  if (
    ["UNKNOWN_USER", "RECIPIENT_FAILURE", "CONTENT_OR_AUTH"].includes(
      classification,
    )
  )
    return { state: "failed" };
  if (message.pin_reason === "LOST_AFTER_DATA")
    return {
      state: "deferred",
      pin: message.pinned_exit,
      pinReason: message.pin_reason,
      long: true,
    };
  if (["GREYLIST", "RATE_LIMIT", "LOST_AFTER_DATA"].includes(classification))
    return {
      state: "deferred",
      pin: node,
      pinReason: classification,
      long: classification === "LOST_AFTER_DATA",
    };
  if (classification === "UNCLEAR_5XX" && message.unclear_retry_used)
    return { state: "failed" };
  if (["IP_BLOCK", "NETWORK_BLOCK", "UNCLEAR_5XX"].includes(classification))
    return {
      state: "deferred",
      alternate: true,
      unclear: classification === "UNCLEAR_5XX",
      tried: [...new Set([...(message.tried_exits || []), node])],
      networks: [
        ...new Set(
          [...(message.tried_networks || []), network].filter(Boolean),
        ),
      ],
    };
  return {
    state: "deferred",
    pin: message.pinned_exit,
    pinReason: message.pin_reason,
  };
}
