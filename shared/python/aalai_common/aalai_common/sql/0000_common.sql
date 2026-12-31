-- Common tables every AALAI service carries.

-- Transactional outbox: written in the same transaction as the change it describes.
create table event_outbox (
    seq          bigserial primary key,
    id           text unique not null,
    type         text not null,
    source       text not null,
    subject      text,
    tenant_id    text,
    time         timestamptz not null,
    data         jsonb not null,
    published_at timestamptz,
    attempts     int not null default 0,
    last_error   text
);
create index event_outbox_unpublished on event_outbox (seq) where published_at is null;

-- Inbox: makes event handlers idempotent per (event, handler).
create table event_inbox (
    event_id     text not null,
    handler      text not null,
    processed_at timestamptz not null default now(),
    primary key (event_id, handler)
);

-- Row visibility for tenant-owned tables: the request's tenant, or an audited platform scope.
create function aalai_tenant_visible(row_tenant text) returns boolean
language sql stable as $$
    select row_tenant = current_setting('app.tenant_id', true)
        or coalesce(current_setting('app.platform_scope', true), '') = 'on'
$$;
