-- Invites to become a person's family delegate. The adult who invites is the dependent of the link that accepting
-- one makes. Its one-time code is shown to them once and kept here only as its SHA-256.

create table delegation_invites (
  id               text primary key,  -- dli_
  dependent_id     text not null references users,  -- the inviting adult
  code_hash        text not null unique,  -- SHA-256 of the code, never the code
  created_at       timestamptz not null default now(),
  expires_at       timestamptz not null,
  accepted_at      timestamptz,
  accepted_link_id text references dependents,
  cancelled_at     timestamptz,
  check ((accepted_at is null) = (accepted_link_id is null)),  -- an accepted invite made a link
  check (accepted_at is null or cancelled_at is null)  -- used or cancelled, never both
);

-- An adult's invites neither used nor cancelled: the open ones, counted against the limit and listed, are those of
-- them that have not expired.
create index delegation_invites_open on delegation_invites (dependent_id)
  where accepted_at is null and cancelled_at is null;

-- The delegates an adult has chosen are the active family-delegate links of which the adult is the dependent:
-- listed, and counted against the limit.
create index dependents_active_delegates on dependents (dependent_id)
  where type = 'family_delegate' and status = 'active';
