-- Delivery order and the audit sink.
--  * events.seq: arrival order (received_at ties inside a publish batch).
--  * deliveries.seq: per-subscriber FIFO - only a subscriber's oldest pending delivery is due.
--  * the audit subscription exists from the start, so audit records published before the audit
--    service first registers are queued for it, never dropped.
alter table events add column seq bigserial;
create unique index events_seq_idx on events (seq);

alter table deliveries add column seq bigint;
update deliveries d set seq = e.seq from events e where e.id = d.event_id;
alter table deliveries alter column seq set not null;
create index deliveries_head_idx on deliveries (subscriber, seq) where status = 'pending';

insert into subscriptions (subscriber, event_types) values ('audit', array['audit.recorded'])
on conflict (subscriber) do nothing;
