"""Initial schema: users, teams, memberships, projects, audit log, with row-level security.

How isolation works
-------------------
* Tables are owned by the migration role. At runtime the API switches every
  connection to a restricted role (default `shipgate_app`) that does not own the
  tables, so row-level security (RLS) applies to it.
* Each transaction sets `app.user_id`. Policies only expose rows of teams the
  current user belongs to.
* A few operations must see rows before the user can (sign-up, login, creating a
  team). They run through small SECURITY DEFINER functions in schema `sg` that
  check their own preconditions.

Revision ID: 0001
Revises:
Create Date: 2026-12-09
"""

from alembic import op

from app.config import get_settings

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    role = get_settings().app_db_role  # validated as a plain identifier

    # --- application role -------------------------------------------------
    op.execute(
        f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN
                CREATE ROLE "{role}" NOLOGIN NOINHERIT;
            END IF;
            -- The migration role must be able to SET ROLE to the app role.
            IF current_setting('server_version_num')::int >= 160000 THEN
                EXECUTE format('GRANT %I TO %I WITH INHERIT FALSE, SET TRUE', '{role}', current_user);
            ELSE
                EXECUTE format('GRANT %I TO %I', '{role}', current_user);
            END IF;
        END
        $$;
        """  # noqa: S608 - role name is validated as a plain identifier in Settings
    )

    # --- tables -------------------------------------------------------------
    op.execute(
        """
        CREATE TABLE users (
            id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            email         varchar(320) NOT NULL,
            password_hash varchar(255) NOT NULL,
            token_version integer NOT NULL DEFAULT 0,
            created_at    timestamptz NOT NULL DEFAULT now()
        );
        CREATE UNIQUE INDEX users_email_lower_key ON users (lower(email));

        CREATE TABLE teams (
            id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            name       varchar(80) NOT NULL CHECK (length(btrim(name)) > 0),
            created_by uuid NOT NULL REFERENCES users(id),
            created_at timestamptz NOT NULL DEFAULT now()
        );

        CREATE TABLE memberships (
            team_id    uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
            user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role       varchar(16) NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
            created_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (team_id, user_id)
        );
        CREATE INDEX memberships_user_idx ON memberships (user_id);

        CREATE TABLE projects (
            id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            team_id     uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
            name        varchar(80) NOT NULL CHECK (length(btrim(name)) > 0),
            repo_url    varchar(300) NOT NULL,
            preview_url varchar(300),
            created_by  uuid NOT NULL REFERENCES users(id),
            created_at  timestamptz NOT NULL DEFAULT now(),
            UNIQUE (team_id, name)
        );

        CREATE TABLE audit_log (
            id         bigserial PRIMARY KEY,
            team_id    uuid REFERENCES teams(id) ON DELETE SET NULL,
            user_id    uuid REFERENCES users(id) ON DELETE SET NULL,
            action     varchar(64) NOT NULL,
            detail     varchar(300),
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX audit_log_team_idx ON audit_log (team_id, created_at DESC);
        """
    )

    # --- helper functions ---------------------------------------------------
    op.execute(
        """
        CREATE SCHEMA sg;

        CREATE FUNCTION sg.current_user_id() RETURNS uuid
            LANGUAGE sql STABLE
            AS $$ SELECT nullif(current_setting('app.user_id', true), '')::uuid $$;

        -- Team ids of the current user. Definer rights avoid policy recursion on memberships.
        CREATE FUNCTION sg.my_team_ids() RETURNS SETOF uuid
            LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
            AS $$ SELECT team_id FROM memberships WHERE user_id = sg.current_user_id() $$;

        CREATE FUNCTION sg.my_role(p_team uuid) RETURNS text
            LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
            AS $$ SELECT role FROM memberships
                  WHERE team_id = p_team AND user_id = sg.current_user_id() $$;

        -- Login lookup: the user is not known yet, so RLS would hide the row.
        CREATE FUNCTION sg.find_login(p_email text)
            RETURNS TABLE (id uuid, password_hash text, token_version integer)
            LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
            AS $$ SELECT u.id, u.password_hash, u.token_version
                  FROM users u WHERE lower(u.email) = lower(p_email) $$;

        -- Sign-up: creates the user, a personal team and the owner membership.
        CREATE FUNCTION sg.register_user(p_email text, p_hash text) RETURNS uuid
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp
            AS $$
            DECLARE uid uuid; tid uuid;
            BEGIN
                INSERT INTO users (email, password_hash) VALUES (p_email, p_hash) RETURNING id INTO uid;
                INSERT INTO teams (name, created_by) VALUES ('Personal', uid) RETURNING id INTO tid;
                INSERT INTO memberships (team_id, user_id, role) VALUES (tid, uid, 'owner');
                INSERT INTO audit_log (team_id, user_id, action) VALUES (tid, uid, 'user.signup');
                RETURN uid;
            END $$;

        -- New team owned by the current user.
        CREATE FUNCTION sg.create_team(p_name text) RETURNS uuid
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp
            AS $$
            DECLARE uid uuid := sg.current_user_id(); tid uuid;
            BEGIN
                IF uid IS NULL THEN
                    RAISE EXCEPTION 'not authenticated' USING ERRCODE = '42501';
                END IF;
                INSERT INTO teams (name, created_by) VALUES (p_name, uid) RETURNING id INTO tid;
                INSERT INTO memberships (team_id, user_id, role) VALUES (tid, uid, 'owner');
                INSERT INTO audit_log (team_id, user_id, action, detail)
                    VALUES (tid, uid, 'team.create', left(p_name, 300));
                RETURN tid;
            END $$;

        -- Resolve an email to a user id, only for owners/admins adding a member.
        CREATE FUNCTION sg.find_user_for_team(p_team uuid, p_email text) RETURNS uuid
            LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp
            AS $$
            BEGIN
                IF coalesce(sg.my_role(p_team), '') NOT IN ('owner', 'admin') THEN
                    RAISE EXCEPTION 'not allowed' USING ERRCODE = '42501';
                END IF;
                RETURN (SELECT id FROM users WHERE lower(email) = lower(p_email));
            END $$;

        -- Members of a team with their emails, visible only to members of that team.
        CREATE FUNCTION sg.team_members(p_team uuid)
            RETURNS TABLE (user_id uuid, email text, role text)
            LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
            AS $$ SELECT m.user_id, u.email, m.role
                  FROM memberships m JOIN users u ON u.id = m.user_id
                  WHERE m.team_id = p_team AND sg.my_role(p_team) IS NOT NULL
                  ORDER BY m.created_at $$;

        REVOKE ALL ON ALL FUNCTIONS IN SCHEMA sg FROM PUBLIC;
        """
    )

    # --- row-level security policies -----------------------------------------
    op.execute(
        """
        ALTER TABLE users       ENABLE ROW LEVEL SECURITY;
        ALTER TABLE teams       ENABLE ROW LEVEL SECURITY;
        ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
        ALTER TABLE projects    ENABLE ROW LEVEL SECURITY;
        ALTER TABLE audit_log   ENABLE ROW LEVEL SECURITY;

        CREATE POLICY users_self_select ON users FOR SELECT
            USING (id = sg.current_user_id());
        CREATE POLICY users_self_update ON users FOR UPDATE
            USING (id = sg.current_user_id()) WITH CHECK (id = sg.current_user_id());

        CREATE POLICY teams_member_select ON teams FOR SELECT
            USING (id IN (SELECT sg.my_team_ids()));
        CREATE POLICY teams_admin_update ON teams FOR UPDATE
            USING (sg.my_role(id) IN ('owner', 'admin'))
            WITH CHECK (sg.my_role(id) IN ('owner', 'admin'));
        CREATE POLICY teams_owner_delete ON teams FOR DELETE
            USING (sg.my_role(id) = 'owner');

        CREATE POLICY memberships_member_select ON memberships FOR SELECT
            USING (team_id IN (SELECT sg.my_team_ids()));
        CREATE POLICY memberships_admin_insert ON memberships FOR INSERT
            WITH CHECK (sg.my_role(team_id) IN ('owner', 'admin') AND role <> 'owner');
        CREATE POLICY memberships_admin_delete ON memberships FOR DELETE
            USING (sg.my_role(team_id) IN ('owner', 'admin') AND role <> 'owner');

        CREATE POLICY projects_member_select ON projects FOR SELECT
            USING (team_id IN (SELECT sg.my_team_ids()));
        CREATE POLICY projects_member_insert ON projects FOR INSERT
            WITH CHECK (team_id IN (SELECT sg.my_team_ids()) AND created_by = sg.current_user_id());
        CREATE POLICY projects_member_update ON projects FOR UPDATE
            USING (team_id IN (SELECT sg.my_team_ids()))
            WITH CHECK (team_id IN (SELECT sg.my_team_ids()));
        CREATE POLICY projects_admin_delete ON projects FOR DELETE
            USING (sg.my_role(team_id) IN ('owner', 'admin'));

        -- Admins see their team's log; everyone sees their own events.
        CREATE POLICY audit_select ON audit_log FOR SELECT
            USING (user_id = sg.current_user_id() OR sg.my_role(team_id) IN ('owner', 'admin'));
        CREATE POLICY audit_self_insert ON audit_log FOR INSERT
            WITH CHECK (user_id = sg.current_user_id()
                        AND (team_id IS NULL OR team_id IN (SELECT sg.my_team_ids())));
        """
    )

    # --- grants: the app role gets only what it needs --------------------------
    op.execute(
        f"""
        GRANT USAGE ON SCHEMA public, sg TO "{role}";
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA sg TO "{role}";
        GRANT SELECT, UPDATE ON users TO "{role}";
        GRANT SELECT, UPDATE, DELETE ON teams TO "{role}";
        GRANT SELECT, INSERT, DELETE ON memberships TO "{role}";
        GRANT SELECT, INSERT, UPDATE, DELETE ON projects TO "{role}";
        GRANT SELECT, INSERT ON audit_log TO "{role}";
        GRANT USAGE ON SEQUENCE audit_log_id_seq TO "{role}";
        """
    )


def downgrade() -> None:
    role = get_settings().app_db_role
    op.execute(
        f"""
        DROP TABLE IF EXISTS audit_log, projects, memberships, teams, users CASCADE;
        DROP SCHEMA IF EXISTS sg CASCADE;
        REVOKE USAGE ON SCHEMA public FROM "{role}";
        """
    )
