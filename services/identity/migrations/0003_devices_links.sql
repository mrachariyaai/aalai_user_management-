-- Devices a person signs in from, and the names other systems know an identity by.

create table devices (
  id           text primary key,
  identity_id  text not null references identities,
  name         text,
  platform     text,
  user_agent   text,
  token_hash   text not null unique,
  created_at   timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  revoked_at   timestamptz
);

create index devices_identity on devices (identity_id);

create table external_identity_links (
  system      text not null,
  external_id text not null,
  identity_id text not null references identities,
  created_at  timestamptz not null default now(),
  primary key (system, external_id)
);
