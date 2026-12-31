-- Personal fields leave the append-only chain: they live in an erasable side table, and the chain
-- row keeps only a salted digest of them. Rows written before this keep their raw fields.

alter table audit_events add column personal_digest char(64);

-- Deliberately without an append-only trigger: erasure deletes rows here.
create table audit_personal (
  seq          bigint primary key references audit_events (seq),
  salt         bytea not null,
  actor_id     text,
  on_behalf_of text,
  ip           text,
  user_agent   text,
  created_at   timestamptz not null default now()
);
create index audit_personal_actor_idx on audit_personal (actor_id, seq);
create index audit_personal_behalf_idx on audit_personal (on_behalf_of, seq);
