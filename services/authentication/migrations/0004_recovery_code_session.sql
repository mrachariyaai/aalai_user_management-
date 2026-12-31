-- The session that made each recovery code. When a person adds their first second factor, the codes
-- left that another session made are revoked: a token taken from a fresh session before then could
-- otherwise have made codes that recover the account alone. Codes made before this column was
-- added have none, and are revoked as another session's.
alter table authenticators add column session_id text;  -- recovery_code: the session that made it
