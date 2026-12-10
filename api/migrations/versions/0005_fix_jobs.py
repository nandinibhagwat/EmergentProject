"""Fix jobs: the AI agent writes fixes in the background, after the scan.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-10
"""

from alembic import op

from app.config import get_settings

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    role = get_settings().app_db_role
    op.execute(
        """
        CREATE TABLE fix_jobs (
            id           bigserial PRIMARY KEY,
            team_id      uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
            scan_id      uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            fingerprint  varchar(32) NOT NULL,
            kind         varchar(12) NOT NULL CHECK (kind IN ('auto', 'on_demand')),
            priority     real NOT NULL DEFAULT 0,
            status       varchar(12) NOT NULL DEFAULT 'queued'
                         CHECK (status IN ('queued', 'running', 'done', 'failed', 'skipped')),
            note         varchar(500),
            attempts     integer NOT NULL DEFAULT 0,
            created_by   uuid NOT NULL REFERENCES users(id),
            created_at   timestamptz NOT NULL DEFAULT now(),
            started_at   timestamptz,
            finished_at  timestamptz,
            UNIQUE (scan_id, fingerprint)
        );
        CREATE INDEX fix_jobs_queue ON fix_jobs (priority DESC, created_at) WHERE status = 'queued';

        ALTER TABLE fix_jobs ENABLE ROW LEVEL SECURITY;
        CREATE POLICY fix_jobs_member_select ON fix_jobs FOR SELECT
            USING (team_id IN (SELECT sg.my_team_ids()));
        CREATE POLICY fix_jobs_member_insert ON fix_jobs FOR INSERT
            WITH CHECK (team_id IN (SELECT sg.my_team_ids()) AND created_by = sg.current_user_id()
                        AND team_id = (SELECT s.team_id FROM scans s WHERE s.id = scan_id));
        CREATE POLICY fix_jobs_member_update ON fix_jobs FOR UPDATE
            USING (team_id IN (SELECT sg.my_team_ids()))
            WITH CHECK (team_id IN (SELECT sg.my_team_ids()));

        -- Workers claim across teams, then act as the person who asked, so RLS still
        -- applies to everything they read and write. A person's own request goes first.
        CREATE FUNCTION sg.claim_next_fix_job()
            RETURNS TABLE (job_id bigint, scan_id uuid, fingerprint varchar, kind varchar, actor uuid)
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp
            AS $$
            BEGIN
                RETURN QUERY
                UPDATE fix_jobs j SET status = 'running', started_at = now(), attempts = j.attempts + 1
                WHERE j.id = (
                    SELECT q.id FROM fix_jobs q WHERE q.status = 'queued'
                    ORDER BY (q.kind = 'on_demand') DESC, q.priority DESC, q.created_at
                    FOR UPDATE SKIP LOCKED LIMIT 1
                )
                RETURNING j.id, j.scan_id, j.fingerprint, j.kind, j.created_by;
            END $$;

        -- Jobs stuck in 'running' (worker crashed or redeployed) go back once.
        CREATE FUNCTION sg.requeue_stale_fix_jobs(p_minutes integer) RETURNS integer
            LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp
            AS $$
                WITH j AS (
                    UPDATE fix_jobs SET status = CASE WHEN attempts >= 2 THEN 'failed' ELSE 'queued' END,
                                        note = CASE WHEN attempts >= 2 THEN 'Timed out twice' ELSE note END
                    WHERE status = 'running' AND started_at < now() - make_interval(mins => p_minutes)
                    RETURNING 1
                ) SELECT count(*)::integer FROM j
            $$;

        REVOKE ALL ON FUNCTION sg.claim_next_fix_job(), sg.requeue_stale_fix_jobs(integer) FROM PUBLIC;
        """
    )
    op.execute(
        f"""
        GRANT SELECT, INSERT, UPDATE ON fix_jobs TO "{role}";
        GRANT USAGE ON SEQUENCE fix_jobs_id_seq TO "{role}";
        GRANT EXECUTE ON FUNCTION sg.claim_next_fix_job(), sg.requeue_stale_fix_jobs(integer)
            TO "{role}";
        """  # noqa: S608 - role name is validated as a plain identifier in Settings
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS fix_jobs;
        DROP FUNCTION IF EXISTS sg.claim_next_fix_job(), sg.requeue_stale_fix_jobs(integer);
        """
    )
