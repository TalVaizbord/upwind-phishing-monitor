import json
import os
import socket
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Integer, String, Text, create_engine, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


def _get_database_url() -> str:
    url = os.getenv("DATABASE_URL", "sqlite:///./local_scans.db")
    # Ensure SQLAlchemy uses psycopg v3 when connecting to PostgreSQL/RDS
    if url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg://", 1)
    return url


DATABASE_URL = _get_database_url()

engine_kwargs = {"pool_pre_ping": True}
if DATABASE_URL.startswith("sqlite"):
    engine_kwargs["connect_args"] = {"check_same_thread": False}

engine = create_engine(DATABASE_URL, **engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)


class Base(DeclarativeBase):
    pass


class ScanHistory(Base):
    __tablename__ = "scan_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )
    source: Mapped[str] = mapped_column(String(20), default="web")
    filename: Mapped[str] = mapped_column(String(255), default="raw_input")
    handled_by: Mapped[str] = mapped_column(String(100), default=socket.gethostname)
    sender: Mapped[str] = mapped_column(String(255))
    subject: Mapped[str] = mapped_column(String(255))
    risk_score: Mapped[int] = mapped_column(Integer)
    risk_level: Mapped[str] = mapped_column(String(20))
    is_phishing: Mapped[bool] = mapped_column(Boolean)
    summary: Mapped[str] = mapped_column(Text)
    indicators_json: Mapped[str] = mapped_column(Text)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "source": self.source,
            "filename": self.filename,
            "handled_by": self.handled_by,
            "sender": self.sender,
            "subject": self.subject,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "is_phishing": self.is_phishing,
            "summary": self.summary,
            "indicators": json.loads(self.indicators_json),
        }


def init_db() -> None:
    """Create tables if they do not exist yet."""
    Base.metadata.create_all(bind=engine)


def check_db_connection() -> bool:
    """Verify database reachability (used by health checks)."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def save_scan(report: dict, filename: str = "raw_input", source: str = "web") -> dict:
    """Persist a scan result to the database and return the saved record."""
    record = ScanHistory(
        source=source,
        filename=filename,
        handled_by=socket.gethostname(),
        sender=report["sender"][:255],
        subject=report["subject"][:255],
        risk_score=report["risk_score"],
        risk_level=report["risk_level"],
        is_phishing=report["is_phishing"],
        summary=report["summary"],
        indicators_json=json.dumps(report["indicators"]),
    )
    with SessionLocal() as session:
        session.add(record)
        session.commit()
        session.refresh(record)
        return record.to_dict()


def get_scan_history(limit: int = 20) -> list[dict]:
    """Fetch the most recent scans ordered newest first."""
    with SessionLocal() as session:
        rows = (
            session.query(ScanHistory)
            .order_by(ScanHistory.id.desc())
            .limit(limit)
            .all()
        )
        return [row.to_dict() for row in rows]