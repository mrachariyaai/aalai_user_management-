-- Identity service: who someone is, and the secret their pseudonym is derived from.

create table identities (
  id             text primary key,
  kind           text not null check (kind in ('user', 'business', 'agent', 'application')),
  did            text not null unique,
  status         text not null default 'active'
                 check (status in ('active', 'suspended', 'deletion_requested', 'deleted')),
  encryption_jwk jsonb,
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now()
);

create table pseudonym_secrets (
  identity_id text primary key references identities,
  secret      bytea not null
);
