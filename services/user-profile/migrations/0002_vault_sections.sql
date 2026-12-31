-- Which data-vault sections a person has filled, and at what version: metadata only, never their content.

create table user_profiles (
  identity_id text not null references users,
  section     text not null check (section in ('basic','lifestyle','shopping','location','family')),
  version     bigint not null check (version >= 1),
  updated_at  timestamptz not null default now(),
  primary key (identity_id, section)
);
