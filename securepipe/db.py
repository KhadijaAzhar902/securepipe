"""Scan history persistence (SQLAlchemy; SQLite by default)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, String, Text, create_engine, delete, func, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool

from securepipe.models import Report


class Base(DeclarativeBase):
    pass


class ScanRow(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    target: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    score: Mapped[float] = mapped_column(Float)
    grade: Mapped[str] = mapped_column(String(2))
    passed: Mapped[bool] = mapped_column(Boolean)
    total: Mapped[int] = mapped_column()
    payload: Mapped[str] = mapped_column(Text)


class Store:
    def __init__(self, url: str, max_scans: int = 500) -> None:
        kwargs: dict = {}
        if url.startswith("sqlite") and (":memory:" in url or url.endswith("///")):
            kwargs = {"connect_args": {"check_same_thread": False}, "poolclass": StaticPool}
        elif url.startswith("sqlite"):
            kwargs = {"connect_args": {"check_same_thread": False}}
        self.engine = create_engine(url, **kwargs)
        Base.metadata.create_all(self.engine)
        self._session = sessionmaker(self.engine, expire_on_commit=False)
        self.max_scans = max_scans

    def save(self, report: Report) -> None:
        row = ScanRow(
            id=report.id,
            target=report.target[:255],
            created_at=datetime.fromisoformat(report.created_at).replace(tzinfo=None),
            score=report.score,
            grade=report.grade,
            passed=report.gate.passed,
            total=report.counts.get("total", 0),
            payload=report.model_dump_json(),
        )
        with self._session() as s, s.begin():
            s.add(row)
            excess = s.scalar(select(func.count()).select_from(ScanRow)) - self.max_scans
            if excess > 0:  # retention: drop the oldest scans
                old = s.scalars(select(ScanRow.id).order_by(ScanRow.created_at).limit(excess)).all()
                s.execute(delete(ScanRow).where(ScanRow.id.in_(old)))

    def get(self, scan_id: str) -> Report | None:
        with self._session() as s:
            row = s.get(ScanRow, scan_id)
            return Report.model_validate_json(row.payload) if row else None

    def list(self, limit: int = 100) -> list[dict]:
        with self._session() as s:
            rows = s.scalars(select(ScanRow).order_by(ScanRow.created_at.desc()).limit(limit)).all()
            return [
                {
                    "id": r.id,
                    "target": r.target,
                    "created_at": r.created_at.isoformat() + "+00:00",
                    "score": r.score,
                    "grade": r.grade,
                    "passed": r.passed,
                    "total": r.total,
                }
                for r in rows
            ]

    def delete(self, scan_id: str) -> bool:
        with self._session() as s, s.begin():
            return s.execute(delete(ScanRow).where(ScanRow.id == scan_id)).rowcount > 0
