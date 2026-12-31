-- Sessions, their refresh tokens, and sign-in attempts.

-- One sign-in on one device. It ends when revoked, after refresh_idle_ttl_s without a refresh, or
-- session_max_age_s after it began.
create table sessions (
    id            text primary key,             -- ses_
    identity_id   text not null,
    device_id     text,
    client_id     text,                         -- the application signed in to; null for AALAI's own
    amr           text[] not null default '{}',
    ip            text,
    user_agent    text,
    created_at    timestamptz not null,
    last_seen_at  timestamptz not null,         -- the sign-in, or the latest refresh
    expires_at    timestamptz not null,
    revoked_at    timestamptz,
    revoke_reason text
);
create index sessions_identity_live on sessions (identity_id) where revoked_at is null;
create index sessions_expiry_live on sessions (expires_at) where revoked_at is null;
create index sessions_idle_live on sessions (last_seen_at) where revoked_at is null;

-- Only a refresh token's SHA-256 is kept. Each use rotates it; the new token's parent is the one
-- it replaced.
create table refresh_tokens (
    id         text primary key,                -- rft_
    session_id text not null references sessions (id),
    token_hash text not null unique,
    parent_id  text references refresh_tokens (id),
    created_at timestamptz not null,
    expires_at timestamptz not null,
    rotated_at timestamptz,
    revoked_at timestamptz
);
create index refresh_tokens_session on refresh_tokens (session_id);

-- One row per sign-in attempt, written by the sign-in methods.
create table login_events (
    id          text primary key,               -- lge_
    identity_id text,                           -- null when the attempt named no known identity
    method      text not null,
    result      text not null,
    reason      text,
    device_id   text,
    ip          text,
    user_agent  text,
    occurred_at timestamptz not null
);
create index login_events_identity on login_events (identity_id, occurred_at);
