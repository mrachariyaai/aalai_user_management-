-- A person's sign-in factors besides one-time codes: passkeys, TOTP and recovery codes.

-- A row is never deleted: removing a factor sets revoked_at, and a revoked row is never used again.
create table authenticators (
    id             text primary key,            -- atr_
    identity_id    text not null,
    type           text not null check (type in ('passkey', 'totp', 'recovery_code')),
    name           text,                        -- the person's own label for it
    credential_id  bytea unique,                -- passkey: the WebAuthn credential ID
    public_key     bytea,                       -- passkey: its COSE public key
    sign_count     bigint,                      -- passkey: the signature counter last reported
    transports     text[],                      -- passkey: how the browser may reach the authenticator
    secret_enc     text,                        -- totp: the shared secret, encrypted
    code_hash      text,                        -- recovery_code: the code's HMAC
    last_used_step bigint,                      -- totp: the last time step accepted
    created_at     timestamptz not null,
    confirmed_at   timestamptz,                 -- usable from then on
    last_used_at   timestamptz,
    revoked_at     timestamptz,
    check (type <> 'passkey' or (credential_id is not null and public_key is not null and sign_count is not null))
);
create index authenticators_identity_live on authenticators (identity_id, type) where revoked_at is null;
