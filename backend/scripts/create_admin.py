"""
create_admin.py — one-time creation of a NetShield user.

Usage (inside the backend container):
    docker compose exec backend python -m scripts.create_admin
    docker compose exec backend python -m scripts.create_admin --username alice --role analyst
    docker compose exec backend python -m scripts.create_admin --reset     # change an existing password

The password is always typed interactively (never passed as an argument or
stored in .env) and is never printed or logged.
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import sys

from sqlalchemy import select

MIN_PASSWORD_LENGTH = 12


def _prompt_password() -> str:
    while True:
        pw = getpass.getpass("Password (min 12 chars): ")
        if len(pw) < MIN_PASSWORD_LENGTH:
            print(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
            continue
        if len(pw.encode("utf-8")) > 72:
            print("Password is too long (bcrypt limit is 72 bytes).")
            continue
        if pw != getpass.getpass("Confirm password: "):
            print("Passwords do not match.")
            continue
        return pw


async def _run(username: str, role: str, reset: bool) -> int:
    from database import AsyncSessionLocal, init_db
    from models import User
    from api.auth import hash_password

    await init_db()
    async with AsyncSessionLocal() as db:
        existing = (await db.execute(select(User).where(User.username == username))).scalar_one_or_none()
        if existing and not reset:
            print(f"User '{username}' already exists. Use --reset to change the password.")
            return 1
        if not existing and reset:
            print(f"User '{username}' does not exist.")
            return 1

        password = _prompt_password()
        if existing:
            existing.hashed_password = hash_password(password)
            existing.is_active = True
            action = "updated"
        else:
            db.add(User(username=username, hashed_password=hash_password(password),
                        role=role, is_active=True))
            action = "created"
        await db.commit()
    print(f"User '{username}' {action}.")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Create or reset a NetShield user")
    parser.add_argument("--username", default="admin")
    parser.add_argument("--role", choices=["admin", "analyst"], default="admin")
    parser.add_argument("--reset", action="store_true", help="reset the password of an existing user")
    args = parser.parse_args()
    sys.exit(asyncio.run(_run(args.username, args.role, args.reset)))


if __name__ == "__main__":
    main()
