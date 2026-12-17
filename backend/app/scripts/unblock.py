"""
Lift account locks and IP blocks from the command line (e.g. if you lock
yourself out on 127.0.0.1). Lifted blocks stay in the history.

    python -m app.scripts.unblock --all
    python -m app.scripts.unblock --ip 127.0.0.1
    python -m app.scripts.unblock --username demo_analyst
    python -m app.scripts.unblock --list
"""

import argparse
import sys

from app.database import SessionLocal
from app.models.security_block import BLOCK_TYPE_ACCOUNT, BLOCK_TYPE_IP
from app.services import block_service


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Lift active account locks / IP blocks.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--all", action="store_true", help="lift every active lock and block")
    group.add_argument("--ip", help="lift blocks on this IP address")
    group.add_argument("--username", help="lift the lock on this username")
    group.add_argument("--list", action="store_true", help="only show what is active")
    args = parser.parse_args(argv)

    db = SessionLocal()
    try:
        if args.list:
            blocks = block_service.list_active_blocks(db)
            if not blocks:
                print("No active locks or blocks.")
            for b in blocks:
                until = b.expires_at.astimezone().strftime("%Y-%m-%d %H:%M") if b.expires_at else "never"
                print(f"#{b.id:<5} {b.block_type:<8} {b.value:<40} until {until}  ({b.source}) {b.reason}")
            return 0

        if args.all:
            count = block_service.unblock_matching(db)
        elif args.ip:
            count = block_service.unblock_matching(db, BLOCK_TYPE_IP, args.ip.strip())
        else:
            count = block_service.unblock_matching(db, BLOCK_TYPE_ACCOUNT, args.username.strip())

        print(f"Lifted {count} active lock(s)/block(s).")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
