"""One importance answer per user per feature pair per scan (answering again replaces it)."""

from alembic import op

from app.config import get_settings

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    role = get_settings().app_db_role
    op.execute(
        """
        DELETE FROM importance_labels l
        USING importance_labels newer
        WHERE l.scan_id = newer.scan_id
          AND l.user_id = newer.user_id
          AND least(l.feature_a, l.feature_b) = least(newer.feature_a, newer.feature_b)
          AND greatest(l.feature_a, l.feature_b) = greatest(newer.feature_a, newer.feature_b)
          AND l.id < newer.id;

        CREATE UNIQUE INDEX importance_labels_one_per_pair ON importance_labels
            (scan_id, user_id, least(feature_a, feature_b), greatest(feature_a, feature_b));

        CREATE POLICY labels_own_update ON importance_labels FOR UPDATE
            USING (user_id = sg.current_user_id())
            WITH CHECK (user_id = sg.current_user_id() AND team_id IN (SELECT sg.my_team_ids()));
        """
    )
    op.execute(f'GRANT UPDATE ON importance_labels TO "{role}"')  # noqa: S608 - validated identifier


def downgrade() -> None:
    role = get_settings().app_db_role
    op.execute(f'REVOKE UPDATE ON importance_labels FROM "{role}"')  # noqa: S608
    op.execute("DROP POLICY IF EXISTS labels_own_update ON importance_labels")
    op.execute("DROP INDEX IF EXISTS importance_labels_one_per_pair")
