-- The session that added a person's first second factor (a passkey registered, or a TOTP confirmed,
-- while they held none) is kept on that factor's row, as each recovery code keeps the session that
-- made it. While that session is new it may make recovery codes without MFA, for the person's own
-- setup; no other session from one factor may. Null on any later second factor.
comment on column authenticators.session_id is
    'recovery_code: the session that made it; passkey or totp: the session that added it as the first second factor';
