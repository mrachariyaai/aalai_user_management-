-- Verified email addresses and mobile numbers: the value encrypted, found again by its blind index.

create table identity_credentials (
  id          text primary key,
  identity_id text not null references identities,
  type        text not null check (type in ('email', 'mobile')),
  value_enc   text not null,
  blind_index text not null,
  verified_at timestamptz not null,
  is_primary  boolean not null,
  created_at  timestamptz not null default now(),
  unique (type, blind_index)
);

create index identity_credentials_identity on identity_credentials (identity_id);
