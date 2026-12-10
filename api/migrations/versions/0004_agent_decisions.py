"""Every AI agent decision of a scan, and the team's verdict on it: the fine-tuning set."""

from alembic import op

from app.config import get_settings

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    role = get_settings().app_db_role
    op.execute(
        """
        CREATE TABLE agent_decisions (
            id           bigserial PRIMARY KEY,
            team_id      uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
            scan_id      uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            stage        varchar(16) NOT NULL
                         CHECK (stage IN ('triage', 'importance', 'link', 'fix')),
            item         varchar(200) NOT NULL,
            input        jsonb NOT NULL,
            output       jsonb NOT NULL,
            model        varchar(80),
            prompt_hash  varchar(32) NOT NULL,
            user_verdict varchar(8) CHECK (user_verdict IN ('accept', 'reject')),
            user_note    varchar(500),
            user_id      uuid REFERENCES users(id),
            judged_at    timestamptz,
            created_at   timestamptz NOT NULL DEFAULT now(),
            UNIQUE (scan_id, stage, item)
        );
        CREATE INDEX agent_decisions_team ON agent_decisions (team_id, id);

        ALTER TABLE agent_decisions ENABLE ROW LEVEL SECURITY;
        CREATE POLICY decisions_member_select ON agent_decisions FOR SELECT
            USING (team_id IN (SELECT sg.my_team_ids()));
        CREATE POLICY decisions_member_insert ON agent_decisions FOR INSERT
            WITH CHECK (team_id IN (SELECT sg.my_team_ids())
                        AND team_id = (SELECT s.team_id FROM scans s WHERE s.id = scan_id));
        CREATE POLICY decisions_member_update ON agent_decisions FOR UPDATE
            USING (team_id IN (SELECT sg.my_team_ids()))
            WITH CHECK (team_id IN (SELECT sg.my_team_ids()));
        """
    )
    op.execute(
        f"""
        GRANT SELECT, INSERT, UPDATE ON agent_decisions TO "{role}";
        GRANT USAGE ON SEQUENCE agent_decisions_id_seq TO "{role}";
        """  # noqa: S608 - role name is validated as a plain identifier in Settings
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS agent_decisions")
