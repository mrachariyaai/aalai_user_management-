-- User-profile service: a person's account data and preferences, encrypted at rest.

create table users (
  id          text primary key,  -- the AALAI ID
  account_enc text not null,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);

create table user_preferences (
  identity_id     text primary key references users,
  preferences_enc text not null,
  updated_at      timestamptz not null default now()
);
