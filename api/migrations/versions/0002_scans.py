"""Scans, findings, CI tokens, preview-URL verification and importance labels.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-09
"""

from alembic import op

from app.config import get_settings

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    role = get_settings().app_db_role

    op.execute(
        """
        ALTER TABLE projects
            ADD COLUMN verify_token varchar(64) NOT NULL DEFAULT replace(gen_random_uuid()::text, '-', ''),
            ADD COLUMN preview_verified_at timestamptz,
            ADD COLUMN gate_policy jsonb NOT NULL DEFAULT
                '{"block_on_critical": true, "min_security": 60, "block_on_new_high": true, "block_on_regression": true}';

        CREATE TABLE scans (
            id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            project_id   uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            team_id      uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
            status       varchar(16) NOT NULL DEFAULT 'queued'
                         CHECK (status IN ('queued', 'running', 'done', 'failed')),
            trigger      varchar(16) NOT NULL DEFAULT 'manual' CHECK (trigger IN ('manual', 'ci')),
            git_ref      varchar(200),
            commit_sha   varchar(64),
            stage        varchar(40),
            error        varchar(500),
            created_by   uuid NOT NULL REFERENCES users(id),
            created_at   timestamptz NOT NULL DEFAULT now(),
            started_at   timestamptz,
            finished_at  timestamptz,
            overall      real,
            grade        varchar(2),
            security     real,
            quality      real,
            deploy       real,
            verdict      varchar(8),
            report       jsonb,
            diff         jsonb
        );
        CREATE INDEX scans_project_idx ON scans (project_id, created_at DESC);
        CREATE INDEX scans_queue_idx ON scans (created_at) WHERE status = 'queued';

        CREATE TABLE project_tokens (
            id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            project_id   uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            team_id      uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
            name         varchar(80) NOT NULL,
            token_hash   char(64) NOT NULL UNIQUE,
            prefix       varchar(12) NOT NULL,
            created_by   uuid NOT NULL REFERENCES users(id),
            created_at   timestamptz NOT NULL DEFAULT now(),
            last_used_at timestamptz
        );

        CREATE TABLE importance_labels (
            id         bigserial PRIMARY KEY,
            team_id    uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
            scan_id    uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            feature_a  varchar(80) NOT NULL,
            feature_b  varchar(80) NOT NULL,
            winner     varchar(80) NOT NULL,
            signals    jsonb NOT NULL,
            user_id    uuid NOT NULL REFERENCES users(id),
            created_at timestamptz NOT NULL DEFAULT now(),
            CHECK (winner IN (feature_a, feature_b))
        );
        """
    )

    op.execute(
        """
        -- The worker claims the oldest queued scan across all teams, then acts as the
        -- user who started it, so RLS still applies to everything it writes.
        CREATE FUNCTION sg.claim_next_scan() RETURNS TABLE (scan_id uuid, actor uuid)
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp
            AS $$
            BEGIN
                RETURN QUERY
                UPDATE scans s SET status = 'running', started_at = now(), stage = 'starting'
                WHERE s.id = (
                    SELECT id FROM scans WHERE status = 'queued'
                    ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1
                )
                RETURNING s.id, s.created_by;
            END $$;

        -- Scans stuck in 'running' (worker crashed) go back to the queue once.
        CREATE FUNCTION sg.requeue_stale_scans(p_minutes integer) RETURNS integer
            LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp
            AS $$
                WITH s AS (
                    UPDATE scans SET status = CASE WHEN stage = 'requeued' THEN 'failed' ELSE 'queued' END,
                                     stage = 'requeued',
                                     error = CASE WHEN stage = 'requeued' THEN 'Scan timed out twice' ELSE error END
                    WHERE status = 'running' AND started_at < now() - make_interval(mins => p_minutes)
                    RETURNING 1
                ) SELECT count(*)::integer FROM s
            $$;

        -- CI token lookup: the caller presents a token, not a session.
        CREATE FUNCTION sg.resolve_project_token(p_hash text)
            RETURNS TABLE (project_id uuid, team_id uuid, actor uuid)
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp
            AS $$
            BEGIN
                RETURN QUERY
                UPDATE project_tokens t SET last_used_at = now()
                WHERE t.token_hash = p_hash
                  AND EXISTS (SELECT 1 FROM memberships m WHERE m.team_id = t.team_id AND m.user_id = t.created_by)
                RETURNING t.project_id, t.team_id, t.created_by;
            END $$;

        REVOKE ALL ON ALL FUNCTIONS IN SCHEMA sg FROM PUBLIC;
        """
    )

    op.execute(
        """
        ALTER TABLE scans             ENABLE ROW LEVEL SECURITY;
        ALTER TABLE project_tokens    ENABLE ROW LEVEL SECURITY;
        ALTER TABLE importance_labels ENABLE ROW LEVEL SECURITY;

        CREATE POLICY scans_member_select ON scans FOR SELECT
            USING (team_id IN (SELECT sg.my_team_ids()));
        CREATE POLICY scans_member_insert ON scans FOR INSERT
            WITH CHECK (team_id IN (SELECT sg.my_team_ids()) AND created_by = sg.current_user_id()
                        AND team_id = (SELECT p.team_id FROM projects p WHERE p.id = project_id));
        CREATE POLICY scans_member_update ON scans FOR UPDATE
            USING (team_id IN (SELECT sg.my_team_ids()))
            WITH CHECK (team_id IN (SELECT sg.my_team_ids()));

        CREATE POLICY tokens_admin_select ON project_tokens FOR SELECT
            USING (sg.my_role(team_id) IN ('owner', 'admin'));
        CREATE POLICY tokens_admin_insert ON project_tokens FOR INSERT
            WITH CHECK (sg.my_role(team_id) IN ('owner', 'admin') AND created_by = sg.current_user_id()
                        AND team_id = (SELECT p.team_id FROM projects p WHERE p.id = project_id));
        CREATE POLICY tokens_admin_delete ON project_tokens FOR DELETE
            USING (sg.my_role(team_id) IN ('owner', 'admin'));

        CREATE POLICY labels_member_select ON importance_labels FOR SELECT
            USING (team_id IN (SELECT sg.my_team_ids()));
        CREATE POLICY labels_member_insert ON importance_labels FOR INSERT
            WITH CHECK (team_id IN (SELECT sg.my_team_ids()) AND user_id = sg.current_user_id());
        """
    )

    op.execute(
        f"""
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA sg TO "{role}";
        GRANT SELECT, INSERT, UPDATE ON scans TO "{role}";
        GRANT SELECT, INSERT, DELETE ON project_tokens TO "{role}";
        GRANT SELECT, INSERT ON importance_labels TO "{role}";
        GRANT USAGE ON SEQUENCE importance_labels_id_seq TO "{role}";
        """  # noqa: S608 - role name is validated as a plain identifier in Settings
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS importance_labels, project_tokens, scans CASCADE;
        DROP FUNCTION IF EXISTS sg.claim_next_scan(), sg.requeue_stale_scans(integer),
                                sg.resolve_project_token(text);
        ALTER TABLE projects DROP COLUMN IF EXISTS verify_token,
                             DROP COLUMN IF EXISTS preview_verified_at,
                             DROP COLUMN IF EXISTS gate_policy;
        """
    )
