"""Standalone database initialization and demo seeding script."""

from backend.database.seed import seed_demo_data
from database.database import SessionLocal, init_db


def main() -> None:
    init_db()
    db = SessionLocal()
    try:
        seed_demo_data(db)
        print("Database initialized and seeded successfully.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
