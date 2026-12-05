#connections between web service and database

import os
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

#reading the MySQL connection URL from the environment (injected by docker-compose.yml)
#if DATABASE_URL is unset it falls back to the local Docker service URI ('db:3306')
DATABASE_URL = os.getenv(
    "DATABASE_URL", "mysql+pymysql://appuser:apppassword@db:3306/secure_app"
)

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
