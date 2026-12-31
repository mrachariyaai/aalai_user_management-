-- The scope an application's session was granted (OpenID Connect: "openid"), which every refresh
-- re-mints into its access tokens. Null for AALAI's own sessions, for QR sign-ins to an application,
-- and for client credentials, none of which carry a scope.
alter table sessions add column scope text;
