-- Fresh clusters only. Keep the bootstrap superuser out of the application.
DO $$
DECLARE
    secret text := btrim(pg_read_file('/run/secrets/app_password'), E' \r\n');
BEGIN
    IF length(secret) < 32 THEN
        RAISE EXCEPTION 'An application password is required';
    END IF;
    EXECUTE format('CREATE ROLE rc_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L', secret);
END
$$;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO rc_app;
