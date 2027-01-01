import React, { useState } from "react";
import { Button } from "./button";
import { RefreshCw } from "lucide-react";
const when = (value) => (value ? new Date(value).toLocaleString() : "Never");
export function Disposable({ data, api, load }) {
  const [busy, setBusy] = useState(false),
    [message, set] = useState("");
  async function refresh() {
    setBusy(true);
    set("");
    try {
      const result = await api("/admin/disposable/refresh", {});
      await load();
      set(
        result.error
          ? "Refresh failed. Previous list retained."
          : "Active list updated.",
      );
    } catch {
      set("Could not confirm refresh. Check the service and try again.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="panel">
      <h2>Always on · {Number(data.count).toLocaleString()} domains</h2>
      <p>
        MailTunnel rejects listed domains and their subdomains before queueing.
        One blocked recipient rejects the API request. SMTP clients can continue
        with accepted recipients. These rejections appear in Activity and stay
        separate from recipient suppressions.
      </p>
      <p>
        <strong>{data.rejected} rejected</strong> · Refreshed automatically each
        day
      </p>
      <dl>
        <dt>Last successful refresh</dt>
        <dd>{when(data.refreshed)}</dd>
        <dt>Last attempt</dt>
        <dd>
          {when(data.attempted)} · {data.status}
        </dd>
      </dl>
      {data.error && <p role="alert">{data.error} · Last good list retained</p>}
      <p>
        Source ·{" "}
        <a href={data.source} rel="noreferrer" target="_blank">
          {data.source}
        </a>
      </p>
      <p>
        groundcat/disposable-email-domain-list · © 2019 yzyjim ·{" "}
        <a
          href="https://github.com/groundcat/disposable-email-domain-list/blob/master/LICENSE"
          rel="noreferrer"
          target="_blank"
        >
          MIT license
        </a>
      </p>
      <div className="flex flex-wrap items-center gap-4">
        <Button disabled={busy} onClick={refresh}>
          <RefreshCw />
          {busy ? "Refreshing…" : "Refresh list"}
        </Button>
        {["txt", "json"].map((type) => (
          <a key={type} href={"/admin/disposable/domains." + type} download>
            Download {type.toUpperCase()}
          </a>
        ))}
      </div>
      <p role="status">{message}</p>
    </div>
  );
}
