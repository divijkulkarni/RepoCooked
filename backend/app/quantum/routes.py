"""Owner-scoped inventory endpoints. Read-only, local analysis uses POST /api/scans."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.production import account
from app.models.entities import Repository, Scan

from .models import Asset, Inventory
from .reports import cbom, records

router = APIRouter(prefix="/api/quantum", tags=["Quantum readiness"])
Db = Annotated[Session, Depends(get_db)]


def owned():
    return (
        select(
            Inventory.scan_id,
            Inventory.profile,
            Inventory.summary,
            Repository.name,
            Scan.branch,
            Scan.created_at,
            Scan.status,
        )
        .join(Scan, Scan.id == Inventory.scan_id)
        .join(Repository, Repository.id == Scan.repository_id)
        .where(
            Repository.account_id == account(),
            Scan.status.in_(["completed", "partial"]),
        )
    )


def fetch(db, sid):
    match = db.execute(owned().where(Inventory.scan_id == sid)).mappings().first()
    if not match or not match["summary"]:
        raise HTTPException(404, "Completed inventory not found.")
    return match


@router.get("")
def history(db: Db, limit: int = Query(30, ge=1, le=100), offset: int = Query(0, ge=0)):
    return (
        db.execute(
            owned()
            .order_by(Scan.created_at.desc(), Scan.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .mappings()
        .all()
    )


@router.get("/{sid}")
def inventory(
    sid: str,
    db: Db,
    page: int = Query(1, ge=1, le=10000),
    size: int = Query(25, ge=1, le=100),
    category: str = Query("", max_length=30),
    q: str = Query("", max_length=120),
):
    record = fetch(db, sid)
    where = [Asset.scan_id == sid]
    if category:
        where.append(Asset.category == category)
    if q.strip():
        where.append(Asset.search.contains(q.strip().casefold(), autoescape=True))
    count = db.scalar(select(func.count()).select_from(Asset).where(*where))
    rows = db.scalars(
        select(Asset.data)
        .where(*where)
        .order_by(Asset.ordinal)
        .offset((page - 1) * size)
        .limit(size)
    ).all()
    return {**record, "items": rows, "matches": count, "page": page, "size": size}


@router.get("/{sid}/cbom")
def export(sid: str, db: Db):
    summary = fetch(db, sid)["summary"]
    return JSONResponse(
        cbom(summary, records(db, sid)),
        headers={"Content-Disposition": 'attachment; filename="repocooked.cbom.json"'},
    )
