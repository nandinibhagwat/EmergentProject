"""Scans can be stopped: a 'cancelled' status.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-14
"""

from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE scans DROP CONSTRAINT scans_status_check;
        ALTER TABLE scans ADD CONSTRAINT scans_status_check
            CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled'));
        """
    )


def downgrade() -> None:
    op.execute(
        """
        UPDATE scans SET status = 'failed', error = coalesce(error, 'Stopped')
            WHERE status = 'cancelled';
        ALTER TABLE scans DROP CONSTRAINT scans_status_check;
        ALTER TABLE scans ADD CONSTRAINT scans_status_check
            CHECK (status IN ('queued', 'running', 'done', 'failed'));
        """
    )
