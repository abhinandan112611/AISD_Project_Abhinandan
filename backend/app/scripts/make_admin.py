"""
Give a user the admin role (or take it away).

    python -m app.scripts.make_admin <username>
    python -m app.scripts.make_admin <username> --revoke
"""

import argparse
import sys

from app.database import SessionLocal
from app.models.user import User
from app.security.dependencies import ADMIN_ROLE

DEFAULT_ROLE = "analyst"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Make a user an administrator.")
    parser.add_argument("username")
    parser.add_argument("--revoke", action="store_true", help=f"set the role back to '{DEFAULT_ROLE}'")
    args = parser.parse_args(argv)

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.username == args.username).first()
        if user is None:
            print(f"User '{args.username}' not found.")
            return 1
        user.role = DEFAULT_ROLE if args.revoke else ADMIN_ROLE
        db.commit()
        print(f"User '{user.username}' now has role '{user.role}'. Log out and in again to see it in the UI.")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
