import argparse
import getpass
import sys

from app.db.database import SessionLocal
from app.models.user import UserRole
from app.services.users import (
    UserAlreadyExistsError,
    UserValidationError,
    create_user,
)


def create_admin(username: str) -> int:
    password = getpass.getpass("Password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        print("Error: passwords do not match.", file=sys.stderr)
        return 1

    with SessionLocal() as db:
        try:
            user = create_user(
                db, username=username, password=password, role=UserRole.ADMINISTRATOR
            )
        except (UserValidationError, UserAlreadyExistsError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(f"Administrator '{user.username}' created.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli", description="ThreatLens AI administration commands."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    admin_parser = subparsers.add_parser(
        "create-admin", help="Create an administrator (the password is prompted)."
    )
    admin_parser.add_argument("username")

    args = parser.parse_args(argv)
    return create_admin(args.username)


if __name__ == "__main__":
    raise SystemExit(main())