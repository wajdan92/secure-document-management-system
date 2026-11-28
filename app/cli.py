"""Command-line helpers:  flask --app run create-admin | seed-demo | verify-audit"""
import getpass

import click

from . import audit


def register_cli(app):
    @app.cli.command("create-admin")
    @click.argument("username")
    def create_admin(username):
        """Create an administrator account (admins cannot self-register)."""
        from .auth import create_user, validate_password
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Confirm: "):
            raise click.ClickException("Passwords do not match")
        err = validate_password(password)
        if err:
            raise click.ClickException(err)
        uid = create_user(username, password, role="admin")
        audit.log("ADMIN_CREATED", target=f"user:{uid}", actor={"id": None, "username": "cli"},
                  details={"username": username})
        click.echo(f"Admin '{username}' created.")

    @app.cli.command("seed-demo")
    def seed_demo():
        """Create the demo accounts (test data only - no real secrets)."""
        from .auth import create_user
        from .db import get_db
        demo = [("admin", "AdminPass123", "admin"), ("alice", "AlicePass123", "user"),
                ("bob", "BobPass12345", "user"), ("charlie", "CharliePass1", "user")]
        for name, pw, role in demo:
            if get_db().execute("SELECT 1 FROM users WHERE username=?", (name,)).fetchone():
                click.echo(f"  {name} exists, skipped")
                continue
            uid = create_user(name, pw, role)
            audit.log("SEED_USER", target=f"user:{uid}", actor={"id": None, "username": "cli"},
                      details={"username": name, "role": role})
            click.echo(f"  {name:8} / {pw:14} ({role})")

    @app.cli.command("verify-audit")
    def verify_audit():
        """Verify the audit hash chain from the command line."""
        ok, problems, count = audit.verify_chain()
        click.echo(f"{count} entries checked: {'INTACT' if ok else 'TAMPERING DETECTED'}")
        for p in problems:
            click.echo(f"  - {p}")
