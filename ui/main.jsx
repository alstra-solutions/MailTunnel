import { Disposable } from "./disposable";
import { BlocklistAlert, BlocklistKey, Blocklists, summary } from "./blocklists";
import { Records, Tester, Complaints } from "./tools";
import { pairFields, pairingLink } from "../pairing.js";
import { Editor } from "./editor";
import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  startRegistration,
  startAuthentication,
} from "@simplewebauthn/browser";
import {
  Activity,
  ArrowRight,
  AtSign,
  ChartColumn,
  Check,
  Circle,
  Database,
  FileCode,
  Globe,
  KeyRound,
  Layers,
  Mail,
  Network,
  PanelLeft,
  Power,
  Radio,
  RefreshCw,
  Route,
  Settings,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from "lucide-react";
import { Button } from "./button";
import { Input } from "./input";
import "./style.css";
async function api(url, body) {
  let r = await fetch(
    url,
    body
      ? {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        }
      : {},
  );
  if (r.status === 401) location.reload();
  if (r.status === 422 && body?.kind === "Verify exit") {
    const result = await r.json();
    if (result.pairingError) throw Error(result.pairingError);
  }
  if (!r.ok)
    throw Error(
      "Check your credentials, DNS and input. Duplicate entries are rejected.",
    );
  return r.json();
}
const pages = {
  Overview: Layers,
  Activity,
  Deliverability: ChartColumn,
  Routing: Radio,
  "Deliverability Tester": Mail,
  Complaints: ShieldOff,
  "Disposable domains": ShieldOff,
  Domains: Globe,
  Identities: AtSign,
  "Exit Nodes": Route,
  "DNS Health": Radio,
  "SPF Flattening": Network,
  "API Keys": KeyRound,
  "Account Keys": ShieldCheck,
  SMTP: Mail,
  Templates: FileCode,
  Suppressions: ShieldOff,
  Settings,
};
const sections = {
  Overview: "Monitor",
  Domains: "Infrastructure",
  "API Keys": "Sending",
  Suppressions: "Manage",
};
const fields = {
  Domains: ["name"],
  Identities: ["name"],
  "Exit Nodes": ["name", "ip"],
  "SPF Flattening": ["name"],
  "API Keys": ["name"],
  "Account Keys": ["name"],
  SMTP: ["name"],
  Templates: ["name", "subject", "html"],
  Suppressions: ["csv"],
  Mailbox: [
    "address",
    "imap",
    "user",
    "password",
    "smtp",
    "smtpUser",
    "smtpPassword",
  ],
};
const hints = {
  Domains: "Sender domain",
  Identities: "Optional saved sender, for the tester",
  "Exit Nodes": "DNS-only hostname",
  "SPF Flattening": "Envelope domain",
  "API Keys": "Key label",
  "Account Keys": "Account API key label",
  SMTP: "SMTP username",
  Templates: "Numeric template ID",
};
function Brand() {
  return (
    <strong className="brand">
      <span>
        <Route size={20} />
      </span>
      MailTunnel
    </strong>
  );
}
function Login({ registered }) {
  let [error, set] = useState("");
  async function enter(e) {
    e.preventDefault();
    set("");
    try {
      let { options, id, register } = await api("/auth/options", {
        code: new FormData(e.target).get("code"),
      });
      let response = await (register ? startRegistration : startAuthentication)(
        { optionsJSON: options },
      );
      await api("/auth/finish", { id, response });
      location.reload();
    } catch {
      set(
        "Authentication failed. Check the enrollment code or try your passkey again.",
      );
    }
  }
  return (
    <main>
      <form className="login" onSubmit={enter}>
        <Brand />
        <div className="device">
          <KeyRound size={30} />
        </div>
        <h1>{registered ? "Welcome back" : "Set up MailTunnel"}</h1>
        <p>
          {registered
            ? "Use your administrator passkey to continue."
            : "Enter the private enrollment code to register the administrator passkey."}
        </p>
        {!registered && (
          <Input
            required
            name="code"
            placeholder="Enrollment code"
            type="password"
          />
        )}
        <Button>
          {registered ? "Sign in with passkey" : "Create passkey"}
          <ArrowRight />
        </Button>
        {error && <p role="alert">{error}</p>}
      </form>
    </main>
  );
}
function Routing() {
  const [rows, setRows] = useState([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function loadRoutes() {
    setRows(await api("/admin/routing"));
  }

  useEffect(() => {
    loadRoutes().catch((error) => setError(error.message));
  }, []);

  async function change(row, action, block) {
    setBusy(true);
    setError("");
    try {
      await api("/admin/routing", {
        provider: row.provider,
        exit: row.exit,
        action,
        block,
      });
      await loadRoutes();
    } catch (error) {
      setError(error.message);
    } finally {
      setBusy(false);
    }
  }

  const providers = new Map();
  for (const row of rows) {
    if (!providers.has(row.provider)) providers.set(row.provider, []);
    providers.get(row.provider).push(row);
  }
  return (
    <>
      <h2>
        Receiving providers <a href="/admin/export/routing">Export CSV ↓</a>
      </h2>
      {error && <pre role="alert">{error}</pre>}
      {!providers.size && !error && <p>No receiving providers recorded.</p>}
      {[...providers].map(([provider, exits]) => (
        <section className="panel" key={provider}>
          <h3>{provider}</h3>
          <details>
            <summary>Recipient domains ({exits[0].domains.length})</summary>
            <ul>
              {exits[0].domains.map(({ domain, hosts }) => (
                <li key={domain}>
                  {domain} ·{" "}
                  {[...new Set(hosts.map(({ host }) => host))].join(", ")}
                </li>
              ))}
            </ul>
          </details>
          <Table
            rows={exits.map((row) => ({
              ...row,
              cooldown: row.cooldown && new Date(row.cooldown).toLocaleString(),
            }))}
            columns={[
              "exit",
              "cooldown",
              "weight",
              "network",
              "mode",
              "classification",
              "response",
            ]}
            action={(row) => (
              <>
                <select
                  aria-label={"Routing mode for " + row.exit}
                  value={row.mode}
                  disabled={busy}
                  onChange={(event) => change(row, event.target.value)}
                >
                  <option value="auto">Automatic</option>
                  <option value="pin">Pin</option>
                  <option value="exclude">Exclude</option>
                </select>
                {(row.blocks || []).map((block) => (
                  <Button key={block.target + block.scope + block.value} disabled={busy}
                    onClick={() => change(row, "clear", block)}>
                    Clear {block.scope} cooldown {block.scope === "domain" && block.value}
                  </Button>
                ))}
                {row.cooldown && !row.blocks?.length && (
                  <Button disabled={busy} onClick={() => change(row, "clear")}>Clear cooldown</Button>
                )}
              </>
            )}
          />
        </section>
      ))}
    </>
  );
}
function RoutingSettings({ nodes, relay, save }) {
  return (
    <section className="panel">
      <h2>Fallback relay</h2>
      <form className="editor" key={JSON.stringify(relay)} onSubmit={(event) => {
        event.preventDefault();
        save(Object.fromEntries(new FormData(event.currentTarget)), "routing/fallback");
      }}>
        <label>SMTP host <Input name="host" defaultValue={relay?.host} required /></label>
        <label>SMTP port <Input name="port" type="number" min="1" max="65535" defaultValue={relay?.port ?? 587} required /></label>
        <label>TLS <select name="tls" defaultValue={relay?.tls ?? "starttls"}>
          <option value="starttls">Required STARTTLS</option>
          <option value="implicit">Implicit TLS</option>
        </select></label>
        <label>SMTP username <Input name="user" defaultValue={relay?.user} autoComplete="off" /></label>
        <label>SMTP password <Input name="password" type="password" autoComplete="new-password" /></label>
        <Button>Save relay</Button>
        {relay && <Button type="button" onClick={() => save({ remove: true }, "routing/fallback")}>Remove relay</Button>}
      </form>
      <h2>Exit networks</h2>
      {nodes.map(({ name, detail }) => (
        <form className="editor" key={name} onSubmit={(event) => {
          event.preventDefault();
          save({ exit: name, network: new FormData(event.currentTarget).get("network") }, "routing/network");
        }}>
          <label>{name} <Input name="network" defaultValue={detail.routingNetwork || ""}
            placeholder="Automatic ASN or IP range" /></label>
          <Button>Save network</Button>
        </form>
      ))}
    </section>
  );
}

function Table({ rows, columns, action }) {
  return (
    <div className="table">
      <table>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c}>{c}</th>
            ))}
            {action && <th />}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              {columns.map((c) => (
                <td key={c}>
                  {c === "state" ? (
                    <b className={"tag " + row[c]}>{row[c]}</b>
                  ) : c === "events" && Array.isArray(row[c]) ? (
                    <ol>
                      {row[c].map((event, index) => (
                        <li key={index}>
                          {[
                            event.time,
                            event.node,
                            event.network,
                            event.provider,
                            event.reason,
                            event.classification,
                            event.customer,
                            (event.mx_host || event.mx_address) &&
                              "To " +
                                [event.mx_host, event.mx_address]
                                  .filter(Boolean)
                                  .join(" "),
                            event.state === "accepted"
                              ? "Accepted by the recipient's server" +
                                (event.response ? ": " + event.response : "")
                              : event.response || event.status,
                            event.state === "accepted"
                              ? null
                              : event.state || event.channel,
                          ]
                            .filter(Boolean)
                            .join(" · ") || JSON.stringify(event)}
                        </li>
                      ))}
                    </ol>
                  ) : typeof row[c] === "object" && row[c] ? (
                    JSON.stringify(row[c])
                  ) : (
                    (row[c] ?? "—")
                  )}
                </td>
              ))}
              {action && <td>{action(row)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
      {!rows.length && <p className="empty">No records yet</p>}
    </div>
  );
}
function App() {
  let [status, S] = useState(),
    [data, D] = useState(),
    [review, reviewSet] = useState(() =>
      location.hash.startsWith("#pair=")
        ? pairingLink(location.hash) || false
        : null,
    ),
    [page, P] = useState(review !== null ? "Exit Nodes" : "Overview"),
    [msg, M] = useState(""),
    [dns, N] = useState([]),
    [menu, B] = useState(false);
  function load() {
    return api("/admin/data").then(D);
  }
  useEffect(() => {
    api("/status")
      .then((s) => {
        S(s);
        if (s.loggedIn) load();
      })
      .catch(() => M("Service unavailable"));
  }, []);
  useEffect(() => {
    if (data) {
      let id = setInterval(
        () => load().catch(() => M("Unable to refresh")),
        30000,
      );
      return () => clearInterval(id);
    }
  }, [!!data]);
  function check() {
    N([]);
    api("/admin/dns")
      .then(N)
      .catch(() => M("DNS checks failed"));
  }
  function go(name) {
    P(name);
    M("");
    B(false);
    if (name === "DNS Health") check();
  }
  if (status && !status.loggedIn)
    return <Login registered={status.registered} />;
  if (!data) return <main>{msg || "Connecting…"}</main>;
  let { resources, activity, stats, suppressed, controller, host, smtpHost } =
    data;
  let items = (kind) => resources.filter((x) => x.kind === kind);
  const existing =
    review && items("Exit Nodes").find((r) => r.name === review.name);
  function dismissReview() {
    reviewSet(null);
    history.replaceState(null, "", location.pathname + location.search);
  }
  let sum = (col, state) =>
    stats
      .filter((x) => !state || x.state === state)
      .reduce((a, x) => a + x[col], 0);
  async function save(body, path = "save") {
    M("");
    try {
      let r = await api("/admin/" + path, body);
      M(r.secret || "Saved");
      await load();
      return true;
    } catch (e) {
      M(e.message);
    }
  }
  function form(kind) {
    return (
      <form
        key={kind + (review?.name || "")}
        className="editor"
        onSubmit={async (e) => {
          e.preventDefault();
          let f = e.target;
          const values = Object.fromEntries(new FormData(f));
          if (kind === "Exit Nodes") {
            const entry = pairFields(values.name.trim(), values.ip.trim());
            if (
              !entry ||
              [host, smtpHost].includes(entry.name) ||
              items("Domains").some((r) => r.name === entry.name)
            )
              return M(
                "Use a dedicated DNS hostname and a public IPv4 address.",
              );
            if (items(kind).some((r) => r.name === entry.name))
              return M(
                "This hostname already exists. Check its address in the table below.",
              );
            if (
              !confirm(
                "Add " +
                  entry.name +
                  " at " +
                  entry.ip +
                  " as a paused exit? Only add servers you control.",
              )
            )
              return;
            if (await save({ kind, ...entry })) {
              dismissReview();
              f.reset();
              M(
                "Paused exit added. Choose Verify in its row to check the signature. No mail sent.",
              );
            }
          } else if (await save({ kind, ...values })) f.reset();
        }}
      >
        {fields[kind].map((k) => (
          <label key={k}>
            {k === "name"
              ? hints[kind]
              : k === "ip"
                ? "Public IPv4 address"
                : k === "csv"
                  ? "Email addresses or CSV with email first"
                  : k
                      .replace("smtp", "Optional SMTP ")
                      .replace("imap", "IMAP host")}
            {["csv", "html"].includes(k) ? (
              <textarea required name={k} />
            ) : (
              <Input
                name={k}
                defaultValue={
                  kind === "Exit Nodes" && review ? review[k] : undefined
                }
                type={/password/i.test(k) ? "password" : "text"}
                required={!k.startsWith("smtp")}
              />
            )}
          </label>
        ))}
        <Button>
          {kind === "SPF Flattening"
            ? "Flatten"
            : kind === "Suppressions"
              ? "Import"
              : kind === "Mailbox"
                ? "Save mailbox"
                : "Add"}
          <ArrowRight />
        </Button>
      </form>
    );
  }
  function remove(r) {
    return (
      <button
        aria-label="Remove"
        onClick={() =>
          confirm("Remove this entry?") &&
          save({ kind: page, name: r.name || r.email }, "remove")
        }
      >
        <Trash2 size={16} />
      </button>
    );
  }
  const steps = ["Domains", "Exit Nodes", "API Keys"];
  return (
    <div className="layout">
      <aside className={menu ? "show" : ""}>
        <Brand />
        {Object.entries(pages).map(([name, Icon]) => (
          <React.Fragment key={name}>
            {sections[name] && <small>{sections[name]}</small>}
            <button
              className={name === page ? "active" : ""}
              onClick={() => go(name)}
            >
              <Icon size={17} />
              {name}
            </button>
          </React.Fragment>
        ))}
        <button
          className="logout"
          onClick={async () => {
            await api("/admin/logout", {});
            location.reload();
          }}
        >
          <Power size={16} />
          Sign out
        </button>
      </aside>
      <article>
        <header>
          <button aria-label="Menu" onClick={() => B(!menu)}>
            <PanelLeft size={17} />
          </button>
          Workspace <span>/</span> {page}
          <span className="online">● Connected {data.geo || ""}</span>
        </header>
        <section>
          <div className="heading">
            <h1>{page}</h1>
            <Button
              variant="outline"
              onClick={page === "DNS Health" ? check : load}
            >
              <RefreshCw />
              Refresh
            </Button>
          </div>
          {msg && <pre role="status">{msg}</pre>}
          {["Overview", "Deliverability"].includes(page) && (
            <>
              <BlocklistAlert status={data.blocklist} open={() => go("Exit Nodes")} />
              {!!data.pausedRoutingCustomers?.length && (
                <section className="panel">
                  <h2>Needs attention</h2>
                  {data.pausedRoutingCustomers.map((item) => (
                    <p key={item.customer}>
                      {item.customer} · {item.sender} · Sending paused{" "}
                      <Button onClick={() => save({ customer: item.customer }, "routing/resume")}>Resume sending</Button>
                    </p>
                  ))}
                </section>
              )}
              <div className="cards">
                {[
                  ["Recipients", sum("total"), Database],
                  ["MX accepted", sum("total", "accepted"), Check],
                  ["Opened", sum("opened"), Mail],
                  ["Clicked", sum("clicked"), Activity],
                  ["Active cooldowns", data.routingStats.cooldowns, Radio],
                  ["Reroutes", data.routingStats.reroutes, Activity],
                ].map(([label, value, Icon]) => (
                  <div key={label}>
                    <Icon size={18} />
                    {label}
                    <strong>{value}</strong>
                  </div>
                ))}
              </div>
              <button className="step" onClick={() => go("Disposable domains")}>
                Disposable domains · {data.disposable.rejected} rejected{" "}
                <ArrowRight />
              </button>
              <button className="step" onClick={() => go("Complaints")}>
                Complaints · {data.complaintStats.total} reports ·{" "}
                {data.complaintStats.pending} pending ·{" "}
                {data.complaintStats.correlated} linked deliveries ·{" "}
                {data.complaintStats.blocked} suppression decisions{" "}
                <ArrowRight />
              </button>
              {page === "Overview" && (
                <div className="panel">
                  <h2>Connect your first sender</h2>
                  <p>
                    Register a sender and a remote exit, then verify every DNS
                    record before sending.
                  </p>
                  {steps.map((s, i) => (
                    <button className="step" key={s} onClick={() => go(s)}>
                      {items(s).length ? (
                        <ShieldCheck color="green" />
                      ) : (
                        <Circle />
                      )}
                      {i + 1}. {s}
                      <ArrowRight />
                    </button>
                  ))}
                  <button className="step" onClick={() => go("DNS Health")}>
                    <Radio />
                    Review DNS health
                    <ArrowRight />
                  </button>
                </div>
              )}
              {page === "Deliverability" && (
                <>
                  <p>
                    Acceptance records the MX response. Inbox placement is
                    unknown. Opens and clicks may include automated scans.
                  </p>
                  <Table
                    rows={stats}
                    columns={["state", "total", "opened", "clicked"]}
                  />
                </>
              )}
            </>
          )}
          {["Activity", "Overview"].includes(page) && (
            <>
              <h2>
                Recent deliveries{" "}
                <a href="/admin/export/activity">Export CSV ↓</a>
              </h2>
              <Table
                rows={activity}
                columns={
                  page === "Overview"
                    ? ["recipient", "subject", "state", "created"]
                    : [
                        "recipient",
                        "subject",
                        "state",
                        "waiting_for",
                        "attempts",
                        "events",
                        "ref",
                        "sender",
                        "submission_exit",
                        "created",
                        "opened",
                        "clicked",
                      ]
                }
              />
            </>
          )}
          {page === "Routing" && <Routing />}
          {page === "DNS Health" && <Records records={dns} />}
          {page === "Deliverability Tester" && <Tester api={api} data={data} />}
          {page === "Disposable domains" && (
            <Disposable data={data.disposable} api={api} load={load} />
          )}
          {page === "Complaints" && <Complaints data={data} save={save} />}
          {page === "Exit Nodes" && (
            <div className="panel">
              <h2>Pair an installed exit</h2>
              <p>
                Check the hostname and public IPv4 against your VPS. Add creates
                a paused entry. Choose Verify in its row to test the controller
                signature over HTTPS. No exit key is required. Leave SPF and
                delivery off while reviewing.
              </p>
              {review !== null && (
                <div role="status">
                  <strong>
                    {!review
                      ? "Invalid pairing link. Enter the details manually."
                      : existing
                        ? existing.detail.ip === review.ip
                          ? "Already added. Check the matching row below."
                          : "Address mismatch. Check your VPS before proceeding."
                        : "Review the prefilled details before adding this server."}
                  </strong>
                  {review && (
                    <p>
                      {review.name} · {review.ip}
                    </p>
                  )}
                  <button onClick={dismissReview}>Dismiss link</button>
                </div>
              )}
              <details>
                <summary>Install a new exit on a dedicated VPS</summary>
                <p>
                  New exits are paused. Verify the signature, authorize SPF,
                  then review DNS Health and queued recipients before enabling
                  delivery. Use a dedicated Linux VPS with Docker and Compose v2.
                  Disable host swap and set a DNS-only A record and matching
                  provider PTR. Allow inbound TCP 80 and 443 and outbound TCP
                  25 and 853. Run these commands from a root shell.
                </p>
                <pre>
                  {'git clone --branch main https://github.com/alstra-solutions/MailTunnel-Exit.git /opt/mailtunnel-exit\ncd /opt/mailtunnel-exit\numask 077\nread -rp "New DNS-only hostname: " EXIT_HOST\nprintf "%s\\n" "EXIT_HOST=$EXIT_HOST" "CONTROLLER_KEY=' +
                    controller +
                    '" > .env\ndocker compose up -d --build'}
                </pre>
                <p>
                  Use the exit service hostname for inbound SMTP. Point its
                  DNS-only A record at the exit IP. Caddy issues the TLS
                  certificate for that hostname.
                </p>
                <p>
                  For native bounce reception, use an IPv4-only DNS target
                  and allow inbound TCP 25. Run the bounce installer after HTTPS
                  has a valid certificate. Publish the bounce MX records shown
                  in DNS Health.
                </p>
                <pre>sudo bash deploy/bounce-install.sh {host}</pre>
                <p>
                  On the VPS, run the submission installer from
                  /opt/mailtunnel-exit. Allow inbound TCP 465, 587 and 2525 on
                  both the VPS firewall and the provider firewall. Enable
                  submission in the exit row and review DNS Health.
                </p>
                <pre>sudo bash deploy/submission-install.sh {host}</pre>
              </details>
            </div>
          )}
          {page === "Exit Nodes" && (
            <Blocklists status={data.blocklist} save={save} />
          )}
          {page === "SMTP" && (
            <div className="panel">
              {data.publicControllerSmtp && <p>
                {smtpHost} · 465 / 2465 · Implicit TLS (443 with configured SNI
                proxy) · 587 / 2525 STARTTLS
              </p>}
              {Object.entries(data.submission || {}).map(([name, result]) =>
                result.ports.length > 0 && (
                  <p key={name}>
                    {name} · {result.ports.map((port) =>
                      `${port} (${port === 465 ? "Implicit TLS" : "STARTTLS"})`,
                    ).join(" · ")}
                  </p>
                ),
              )}
              {!data.publicControllerSmtp &&
                !Object.values(data.submission || {}).some((result) => result.ports.length) &&
                <p>No public SMTP endpoint is ready. See Exit Nodes for listener status.</p>}
              <p>
                In Listmonk or another SMTP client, use the listed hostname,
                port and encryption mode. Keep certificate verification enabled
                and use the same SMTP username and password on any listed host.
              </p>
              <p>
                Send from any address on a domain that is added and has its DKIM
                record published. Add a subdomain separately to send from it.
                Activity shows refused messages with the reason.
              </p>
            </div>
          )}
          {page === "API Keys" && (
            <pre>
              POST https://{host}/api/v2/emails · X-Api-Key · Copy each
              generated secret now.
            </pre>
          )}
          {page === "SPF Flattening" && (
            <div className="panel">
              <h2>Authorize the envelope sender</h2>
              <p>
                Verify an exit and authorize its IP for SPF while delivery stays
                paused. Check DNS Health for the effective return path. Native
                mode uses bounce under each sender domain by default.
              </p>
              <p>
                DNS Health shows direct IPs and a shared include. Publish one
                policy per domain. Direct snapshots need refreshing whenever
                providers change.
              </p>
              {data.sharedPolicy ? (
                <pre>
                  {data.shared} · TXT{"\n"}
                  {data.sharedPolicy}
                </pre>
              ) : (
                <p role="status">{data.emptySPF}</p>
              )}
              <p>
                {data.managedEnabled
                  ? data.sharedPolicy
                    ? "Automatic publishing enabled every five minutes."
                    : "Automatic publishing suspended."
                  : "Automatic publishing disabled."}{" "}
                Only the managed shared record can be changed. Sender records
                stay under your control.
              </p>
              <Button
                disabled={
                  (!data.managedReady || !data.sharedPolicy) &&
                  !data.managedEnabled
                }
                onClick={() =>
                  confirm(
                    "Change automatic publishing of the shared SPF record?",
                  ) &&
                  save({ kind: "Manage SPF", enable: !data.managedEnabled })
                }
              >
                {data.managedEnabled
                  ? "Disable publishing"
                  : "Enable publishing"}
              </Button>
              {!data.managedReady && (
                <p>
                  Configure a zone-scoped Cloudflare DNS edit token, zone ID and
                  write permission on the service to opt in.
                </p>
              )}
            </div>
          )}
          {fields[page] && !(page === "Exit Nodes" && existing) && form(page)}
          {fields[page] &&
            !["Suppressions", "SPF Flattening"].includes(page) && (
              <Table
                rows={items(page).map((r) => ({
                  ...r,
                  ip: r.detail.ip,
                  delivery:
                    r.detail.paused !== false
                      ? "Paused"
                      : data.blocklist.exits.some(
                            (x) => x.exit === r.name && x.skipped,
                          )
                        ? "Enabled · skipped while blocklisted"
                        : "Enabled",
                  blocklist: summary(
                    data.blocklist.exits.find((x) => x.exit === r.name),
                  ),
                  pairing: r.detail.verified ? "Verified" : "Pending",
                  spf: r.detail.authorized ? "Authorized" : "Off",
                  submission: data.submission?.[r.name]?.status || "Disabled",
                  smtp_ports: data.submission?.[r.name]?.ports.join(", ") || "—",
                  rate_limited: data.submission?.[r.name]?.limited || 0,
                }))}
                columns={
                  page === "Exit Nodes"
                    ? ["name", "ip", "pairing", "spf", "delivery", "blocklist", "submission", "smtp_ports", "rate_limited"]
                    : ["name"]
                }
                action={(r) => (
                  <>
                    {page === "Exit Nodes" && (
                      <div className="flex gap-3">
                        <button
                          onClick={() =>
                            save({ kind: "Verify exit", name: r.name })
                          }
                        >
                          Verify
                        </button>
                        {r.detail.verified && (
                          <button
                            onClick={() => save({
                              kind: "Exit submission",
                              name: r.name,
                              enable: !r.detail.submission,
                            })}
                          >
                            {r.detail.submission ? "Disable submission" : "Enable submission"}
                          </button>
                        )}
                        {r.detail.verified && (
                          <button
                            onClick={() =>
                              confirm(
                                "Change SPF authorization for this IP? Revoking also pauses delivery. After the last revocation, remove obsolete DNS authorizations manually.",
                              ) &&
                              save({
                                kind: r.detail.authorized
                                  ? "Revoke SPF"
                                  : "Authorize SPF",
                                name: r.name,
                              })
                            }
                          >
                            {r.detail.authorized
                              ? "Revoke SPF"
                              : "Authorize SPF"}
                          </button>
                        )}
                        {r.detail.authorized && (
                          <button
                            onClick={() =>
                              r.detail.paused === false
                                ? save({ kind: "Pause exit", name: r.name })
                                : confirm(
                                    "Enable delivery? Eligible queued recipients may receive mail immediately.",
                                  ) &&
                                  save({
                                    kind: "Enable exit",
                                    name: r.name,
                                    confirm: true,
                                  })
                            }
                          >
                            {r.detail.paused === false ? "Pause" : "Enable"}
                          </button>
                        )}
                      </div>
                    )}
                    {page === "Exit Nodes" &&
                      r.detail.verified &&
                      r.detail.paused && (
                        <div className="flex gap-3">
                          <button
                            onClick={() =>
                              save({ kind: "Check updater", name: r.name })
                            }
                          >
                            Check updater
                          </button>
                          <button
                            onClick={() =>
                              confirm(
                                "Rebuild this paused exit from GitHub main?",
                              ) &&
                              save({
                                kind: "Update",
                                name: r.name,
                                confirm: true,
                              })
                            }
                          >
                            Update exit
                          </button>
                        </div>
                      )}
                    {remove(r)}
                  </>
                )}
              />
            )}
          {page === "Suppressions" && (
            <>
              <h2>
                Suppressed recipients{" "}
                <a href="/admin/export/suppressed">Export CSV ↓</a>
              </h2>
              <Table
                rows={suppressed}
                columns={["email", "reason", "created"]}
                action={remove}
              />
            </>
          )}
          {page === "Settings" && (
            <>
              <h2>Report abuse link</h2>
              <p>
                {data.reportLink
                  ? "On · MailTunnel adds a “Report abuse” link to the end of every message."
                  : "Off · MailTunnel adds no “Report abuse” link to messages."}
              </p>
              <p>
                Turning it off removes only that link from the message text.
                Abuse headers, which carry the same report address, the abuse
                mailbox, feedback reports, links in mail already sent and
                Complaints keep working. The setting is read when a message is
                sent, so a change also applies to queued and scheduled mail and
                to retries.
              </p>
              <Button
                onClick={() =>
                  save({ kind: "Report link", enable: !data.reportLink })
                }
              >
                {data.reportLink ? "Turn off link" : "Turn on link"}
              </Button>
              <BlocklistKey configured={data.blocklist.key} save={save} />
              <h2>Bounce routing</h2>
              <p>
                {data.bounce
                  ? "Exit receiver · " +
                    (data.bounce.exits.join(", ") || "all verified exits") +
                    " · " +
                    (data.bounce.shared ||
                      items("Domains")
                        .map((x) => "bounce." + x.name)
                        .join(", ") ||
                      "Add a sender domain")
                  : "External mailbox mode · exit listener disabled"}
              </p>
              <details>
                <summary>Configure an optional exit receiver</summary>
                <p>
                  Install the bounce receiver on a verified exit first. Allow
                  inbound TCP 25 and use a valid STARTTLS certificate.
                  BOUNCE_EXITS optionally restricts the list to comma-separated
                  verified hostnames. Set BOUNCE_MODE to aligned for bounce
                  under each sender domain or shared with a dedicated
                  BOUNCE_DOMAIN. Publish only the MX and SPF shown in DNS Health
                  for that return path. Use relaxed SPF alignment for sender
                  subdomains. Shared domains need aligned DKIM for DMARC. Keep
                  prior mailboxes available for older reports.
                </p>
                <p>
                  Authenticated permanent 5.1.1 reports suppress the recipient
                  automatically. Activity labels unsigned or untrusted reports
                  unverified_dsn for review. Delays never trigger suppression.
                </p>
              </details>
              <h2>Bounce mailbox</h2>
              <p>
                Immediate SMTP failures are recorded automatically. To track
                later bounces, enter a dedicated mailbox and its IMAP
                credentials (TLS port 993). Its provider must deliver{" "}
                {data.mailbox?.replace("@", "+tag@") || "plus-tagged addresses"}{" "}
                to that same inbox and preserve the tagged To address. Only
                mailbox mode uses the mailbox domain as the SPF envelope sender.
                SMTP on port 465 is optional for credential verification.
                Current mailbox · {data.mailbox || "unconfigured"}
              </p>
              <RoutingSettings nodes={items("Exit Nodes")} relay={data.routingFallback} save={save} />
              {form("Mailbox")}
              <Button
                disabled={!data.mailbox}
                onClick={() => save({ kind: "Scan" })}
              >
                Verify and scan
              </Button>
              <h2>Software updates</h2>
              <p>
                Controller ·{" "}
                {data.updateReady
                  ? "HTTPS deployment hook configured"
                  : "Configure UPDATE_HOOK in the service environment"}
                . For exit updates, pause the verified node in Exit Nodes and
                check its updater first. Updates leave delivery settings
                unchanged.
              </p>
              <Button
                disabled={!data.updateReady}
                onClick={() =>
                  confirm(
                    "Redeploy the controller from GitHub main? Existing sessions will close.",
                  ) && save({ kind: "Update", confirm: true })
                }
              >
                Deploy latest main
              </Button>
            </>
          )}
        </section>
      </article>
    </div>
  );
}
const editToken = location.hash.match(/^#edit=([a-f0-9]{64})$/)?.[1];
if (editToken) history.replaceState(null, "", location.pathname);
createRoot(document.getElementById("root")).render(
  editToken ? <Editor token={editToken} /> : <App />,
);
