-- Local Docker only: a non-superuser owner, so row-level security is really enforced.
-- Change the password if you expose this database anywhere.
CREATE ROLE shipgate_owner LOGIN PASSWORD 'local-dev-only' CREATEROLE;
ALTER DATABASE shipgate OWNER TO shipgate_owner;
ALTER SCHEMA public OWNER TO shipgate_owner;
