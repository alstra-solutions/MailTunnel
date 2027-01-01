import pg from "pg";
import crypto from "node:crypto";
export const env = process.env,
  origin = new URL(env.ORIGIN).origin,
  host = new URL(origin).hostname,
  smtpHost = env.SMTP_HOST || "smtp." + host;
export const pool = new pg.Pool({ connectionString: env.DATABASE_URL });
export const q = async (sql, args = []) => (await pool.query(sql, args)).rows;
export const one = async (...args) => (await q(...args))[0];
export const random = (size = 32) => crypto.randomBytes(size).toString("hex"),
  hash = (s) => crypto.createHash("sha256").update(s).digest("hex");
export const get = async (k) =>
  (await one("select v from config where k=$1", [k]))?.v;
export const put = (k, v) =>
  q(
    "insert into config values($1,$2) on conflict(k) do update set v=excluded.v",
    [k, JSON.stringify(v)],
  );
export async function init() {
  await q(`
create table if not exists config(k text primary key,v jsonb);
create table if not exists resources(kind text,name text,detail jsonb default '{}',primary key(kind,name));
alter table resources add column if not exists id serial;
create unique index if not exists resource_ids on resources(id);
create sequence if not exists template_ids start 100000;
create table if not exists messages(ref text primary key,owner text,sender text,subject text,body jsonb,created timestamptz default now());
alter table messages add column if not exists resent_from text;
alter table messages add column if not exists submission_exit text;
create index if not exists resends on messages(created) where resent_from is not null;
create index if not exists sender_usage on messages(split_part(sender,'@',2),created);
create table if not exists deliveries(id text primary key,ref text references messages,recipient text,state text default 'queued',due timestamptz default now(),attempts int default 0,opened timestamptz,clicked timestamptz,links jsonb default '[]',events jsonb default '[]',unique(ref,recipient));

alter table deliveries add column if not exists complaint_hash text;
create unique index if not exists complaint_token on deliveries(complaint_hash) where complaint_hash is not null;
create table if not exists complaints(
 id text primary key, fingerprint text unique not null, delivery text references deliveries(id) on delete set null,
 channel text not null, category text not null, note text, received timestamptz default now(),
 resolution text default 'pending', reviewed timestamptz);
create index if not exists complaint_time on complaints(received desc);
alter table deliveries add column if not exists bounce_hash text;
create unique index if not exists bounce_token on deliveries(bounce_hash) where bounce_hash is not null;
create table if not exists bounce_reports(delivery text references deliveries(id) on delete cascade,action text,status text,received timestamptz default now(),primary key(delivery,action,status));
alter table bounce_reports add column if not exists trusted boolean not null default false;
alter table deliveries add column if not exists country text;
alter table deliveries add column if not exists next_check timestamptz;
alter table deliveries add column if not exists waiting_for text;
alter table deliveries add column if not exists routing_started timestamptz;
alter table deliveries add column if not exists reroutes int not null default 0;
create table if not exists routing_providers(id text primary key, turn bigint not null default -1);
create table if not exists routing_aliases(alias text primary key, provider text not null references routing_providers(id));
create index if not exists routing_alias_provider on routing_aliases(provider);
create table if not exists routing_domains(domain text primary key, provider text not null references routing_providers(id), routes jsonb not null);
create index if not exists routing_domain_provider on routing_domains(provider);
create table if not exists routing_exits(provider text references routing_providers(id), exit text, strikes int not null default 0, cooldown timestamptz, classification text, response text, rejected timestamptz, mode text not null default 'auto', primary key(provider,exit));
alter table routing_exits add column if not exists rate_until timestamptz;
alter table messages add column if not exists routing_customer text;
alter table deliveries add column if not exists pinned_exit text;
alter table deliveries add column if not exists sending_exit text;
alter table deliveries add column if not exists sending_ip text;
alter table deliveries add column if not exists pinned_ip text;
alter table deliveries add column if not exists routing_waits int not null default 0;
alter table deliveries add column if not exists pin_reason text;
alter table deliveries add column if not exists tried_exits text[] not null default '{}';
alter table deliveries add column if not exists tried_networks text[] not null default '{}';
alter table deliveries add column if not exists unclear_retry_used boolean not null default false;
create table if not exists routing_blocks(
  target text, scope text, value text, strikes int not null, cooldown timestamptz not null,
  primary key(target,scope,value)
);
alter table routing_blocks add column if not exists probe_after timestamptz;
create table if not exists routing_networks(exit text primary key, ip text not null, network text not null, checked timestamptz not null default now());
create table if not exists exit_blocklists(
  exit text primary key, ip text not null, status text not null, listed boolean not null,
  lists jsonb not null, refs jsonb not null, error text, checked timestamptz not null,
  confirmed timestamptz, override timestamptz
);
create table if not exists routing_attempts(
  exit text not null, provider text, domain text not null, customer text, classification text not null,
  attempted timestamptz not null default now()
);
create index if not exists routing_attempt_exit on routing_attempts(exit,attempted);
create index if not exists routing_attempt_time on routing_attempts(attempted);
create index if not exists routing_attempt_customer on routing_attempts(customer,attempted);
create table if not exists routing_customers(
  customer text primary key, sender text not null, strikes int not null default 0,
  paused timestamptz
);
alter table routing_customers add column if not exists resumed timestamptz;
create index if not exists ready on deliveries(state,due);
create table if not exists disposable_rejections(recipient text not null,sender text,channel text not null,created timestamptz default now());
alter table disposable_rejections add column if not exists submission_exit text;
create index if not exists disposable_recent on disposable_rejections(created desc);
create table if not exists submission_refusals(created timestamptz not null default now(),sender text,recipient text,credential text,code int not null,reason text not null,submission_exit text);
create index if not exists refusals_recent on submission_refusals(created desc);
create table if not exists suppressed(email text primary key,reason text,created timestamptz default now());
alter table suppressed add column if not exists id integer generated by default as identity;
create unique index if not exists suppression_ids on suppressed(id);
`);
  if (!(await get("pair"))) {
    let { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    await q("insert into config values('pair',$1) on conflict do nothing", [
      {
        private: privateKey.export({ format: "pem", type: "pkcs8" }),
        public: publicKey
          .export({ format: "der", type: "spki" })
          .toString("base64"),
      },
    ]);
  }
}
export const list = (kind) =>
  q("select name,detail from resources where kind=$1 order by name", [kind]);
export const find = async (kind, name) =>
  (
    await one("select detail from resources where kind=$1 and name=$2", [
      kind,
      name,
    ])
  )?.detail;
export const add = (kind, name, detail) =>
  q("insert into resources values($1,$2,$3)", [kind, name, detail]);
export const suppress = (email, reason) =>
  q("insert into suppressed values($1,$2) on conflict do nothing", [
    email,
    reason,
  ]);
