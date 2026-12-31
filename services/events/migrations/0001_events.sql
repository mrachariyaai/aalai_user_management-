-- Events service: stored events, subscriptions, per-subscriber deliveries.
-- Platform infrastructure (not tenant-facing), so no row-level security here.

create table events (
  id          text primary key,
  type        text not null,
  source      text not null,
  subject     text,
  tenant_id   text,
  time        timestamptz not null,
  data        jsonb not null default '{}'::jsonb,
  received_at timestamptz not null default now()
);
create index events_type_idx on events (type);
create index events_received_idx on events (received_at);

create table subscriptions (
  subscriber  text primary key,
  event_types text[] not null,
  updated_at  timestamptz not null default now()
);

create table deliveries (
  event_id        text not null references events (id),
  subscriber      text not null,
  status          text not null default 'pending' check (status in ('pending', 'delivered', 'dead')),
  attempts        int not null default 0,
  next_attempt_at timestamptz not null default now(),
  last_error      text,
  delivered_at    timestamptz,
  primary key (event_id, subscriber)
);
create index deliveries_due_idx on deliveries (next_attempt_at) where status = 'pending';
