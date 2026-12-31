-- Applications and agents: the identities people register to sign in to AALAI or to act in it.

create table applications (
  id            text primary key references identities,
  owner_id      text not null,
  name          text not null,
  client_type   text not null check (client_type in ('public', 'confidential')),
  redirect_uris text[] not null,
  jwks          jsonb,
  trust_level   text not null default 'unverified'
                check (trust_level in ('unverified', 'verified', 'platform')),
  created_at    timestamptz not null default now()
);

create index applications_owner on applications (owner_id);

create table agents (
  id          text primary key references identities,
  owner_id    text not null,
  name        text not null,
  description text not null,
  signing_jwk jsonb not null,
  created_at  timestamptz not null default now()
);
