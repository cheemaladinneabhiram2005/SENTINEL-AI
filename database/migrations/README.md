# Database Migrations

Schema initialization is handled automatically by `database.database.init_db()`.
Use Alembic in this directory when evolving production schemas:

```bash
alembic init database/migrations
alembic revision --autogenerate -m "initial"
alembic upgrade head
```
