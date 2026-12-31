-- Audit service: one hash-chained, append-only log of audit records.

create table audit_events (
  seq               bigserial primary key,
  id                text not null unique,
  occurred_at       timestamptz not null,
  source_service    text not null,
  actor_id          text,
  actor_type        text not null,
  on_behalf_of      text,
  tenant_id         text,
  action            text not null,
  resource_type     text,
  resource_id       text,
  result            text not null,
  reason            text,
  request_id        text,
  trace_id          text,
  ip                text,
  user_agent        text,
  subject_pseudonym text,
  details           jsonb not null default '{}'::jsonb,
  recorded_at       timestamptz not null default now(),
  prev_hash         char(64) not null,
  hash              char(64) not null unique
);
create index audit_events_actor_idx on audit_events (actor_id, seq);
create index audit_events_tenant_idx on audit_events (tenant_id, seq);
create index audit_events_subject_idx on audit_events (subject_pseudonym, seq);

create function audit_events_append_only() returns trigger language plpgsql as $$
begin
  raise exception 'audit_events is append-only (% rejected)', tg_op
    using errcode = 'insufficient_privilege';
end
$$;

create trigger audit_events_append_only
  before update or delete on audit_events
  for each row execute function audit_events_append_only();

create trigger audit_events_no_truncate
  before truncate on audit_events
  for each statement execute function audit_events_append_only();
