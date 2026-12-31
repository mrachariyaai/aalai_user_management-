-- Outbox rows the broker refused on their own (malformed, too large) are parked, so one bad
-- event cannot block a service's outbox.
alter table event_outbox add column rejected_at timestamptz;
drop index event_outbox_unpublished;
create index event_outbox_unpublished on event_outbox (seq)
    where published_at is null and rejected_at is null;
