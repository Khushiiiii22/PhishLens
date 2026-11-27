import os
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker, declarative_base
from dotenv import load_dotenv
from loguru import logger

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL", "").strip("'\"")

Base = declarative_base()

def get_engine():
    if DATABASE_URL:
        try:
            logger.info("[Database] Connecting to primary DATABASE_URL...")
            connect_args = {"connect_timeout": 3} if DATABASE_URL.startswith("postgresql") else {}
            eng = create_engine(DATABASE_URL, pool_pre_ping=True, connect_args=connect_args)
            with eng.connect() as conn:
                conn.execute(text("SELECT 1"))
            logger.info("[Database] Primary database connected successfully.")
            return eng
        except Exception as exc:
            logger.warning(f"[Database] Primary database unreachable ({exc}). Falling back to local SQLite.")

    logger.info("[Database] Using local SQLite database (sqlite:///./phishlens.db).")
    return create_engine("sqlite:///./phishlens.db", connect_args={"check_same_thread": False})

engine = get_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
