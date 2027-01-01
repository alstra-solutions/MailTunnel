import Handlebars from "handlebars";
import { parseDate } from "chrono-node";
const engine = Handlebars.create();
const helpers = {
  eq: (a, b) => a === b,
  ne: (a, b) => a !== b,
  gt: (a, b) => a > b,
  lt: (a, b) => a < b,
  gte: (a, b) => a >= b,
  lte: (a, b) => a <= b,
  and: (a, b) => a && b,
  or: (a, b) => a || b,
  not: (a) => !a,
  uppercase: (a) => String(a ?? "").toUpperCase(),
  lowercase: (a) => String(a ?? "").toLowerCase(),
  capitalize: (a) => String(a ?? "").replace(/^./, (c) => c.toUpperCase()),
  truncate: (a, n) =>
    String(a).length > n ? String(a).slice(0, n) + "..." : a,
  default: (a, b) => a ?? b,
  raw: (a) => new engine.SafeString(String(a)),
  formatDate: (a, fmt) => {
    let iso = new Date(a).toISOString(),
      map = {
        Y: iso.slice(0, 4),
        m: iso.slice(5, 7),
        d: iso.slice(8, 10),
        H: iso.slice(11, 13),
        i: iso.slice(14, 16),
        s: iso.slice(17, 19),
      };
    return fmt.replace(/[YmdHis]/g, (c) => map[c]);
  },
};
engine.unregisterHelper("log");
engine.registerHelper(helpers);
export function render(s, data, html = false) {
  if (typeof s !== "string") return;
  if (!data || !s.includes("{{")) return s;
  if (
    s.length > 300000 ||
    JSON.stringify(data).length > 100000 ||
    s.includes("{{>") ||
    s.includes("{{#*")
  )
    throw Error();
  let budget = 2000000;
  const each = engine.helpers.each;
  const result = engine.compile(s, {
    noEscape: !html,
    knownHelpersOnly: true,
    knownHelpers: Object.fromEntries(
      Object.keys(helpers).map((k) => [k, true]),
    ),
  })(data, {
    helpers: {
      each: function (collection, opts) {
        let fn = opts.fn;
        return each.call(this, collection, {
          ...opts,
          fn(...args) {
            if (--budget < 0) throw Error();
            let value = fn(...args);
            if ((budget -= value.length) < 0) throw Error();
            return value;
          },
        });
      },
    },
  });
  if (result.length > 2000000) throw Error();
  return result;
}
export function scheduled(value) {
  if (value == null) return new Date();
  if (typeof value !== "string" || value.length > 120) throw Error();
  let date = new Date(value);
  if (isNaN(+date)) date = parseDate(value);
  if (!date || isNaN(+date)) throw Error();
  return date;
}
