-- Links between people: a guardian and the minor they added, or (Task 5) a family delegate and the adult who chose
-- them. A guardian link keeps how and when the guardian was verified, never their evidence.

create table dependents (
  id                   text primary key,  -- dep_
  type                 text not null check (type in ('guardian', 'family_delegate')),
  holder_id            text not null references users,  -- the guardian, or the delegate
  dependent_id         text not null references users,  -- the minor, or the adult who chose the delegate
  status               text not null default 'active' check (status in ('active', 'ended')),
  verification_method  text,
  verified_at          timestamptz,
  idempotency_key_hash text,  -- SHA-256 of the guardian's Idempotency-Key, never the key
  created_at           timestamptz not null default now(),
  ended_at             timestamptz,
  end_reason           text,
  check (holder_id <> dependent_id),
  check ((type = 'guardian') = (verification_method is not null))
);

-- One active guardian per minor.
create unique index dependents_one_guardian on dependents (dependent_id)
  where type = 'guardian' and status = 'active';
-- One active link of each type between two people.
create unique index dependents_one_active_link on dependents (holder_id, dependent_id, type)
  where status = 'active';
-- An add repeated with the same Idempotency-Key finds the link it made.
create unique index dependents_idempotency_key on dependents (holder_id, idempotency_key_hash)
  where idempotency_key_hash is not null;
create index dependents_active_holder on dependents (holder_id) where status = 'active';
