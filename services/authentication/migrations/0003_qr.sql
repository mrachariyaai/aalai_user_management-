-- QR login: a browser shows a QR code, a signed-in person approves it on their phone, and the
-- browser's poll gets the tokens, once.

-- Only the SHA-256 of the nonce and of the poll secret is kept. The requester's IP and user agent
-- are kept here only, to show the person asked to approve who is asking. A session is over at
-- expires_at whatever its status says: every read checks it, and marks it expired.
create table qr_sessions (
    id                   text primary key,      -- qrs_
    nonce_hash           text not null,
    poll_secret_hash     text not null,
    status               text not null default 'pending'
                         check (status in ('pending', 'approved', 'denied', 'consumed', 'expired')),
    client_id            text,                  -- the application to sign in to; null for AALAI's own
    requester_ip         text,
    requester_user_agent text,
    created_at           timestamptz not null,
    expires_at           timestamptz not null,
    approved_by          text,                  -- the person who approved or denied it
    approver_session_id  text,                  -- and the session they did it from
    issued_session_id    text references sessions (id),
    decided_at           timestamptz,
    consumed_at          timestamptz
);
