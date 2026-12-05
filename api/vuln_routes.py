#we have intentionally isolated 3 common vulnerabilities (SQL injection, IDOR/BOLA,
#and broken RBAC/BFLA) so fuzzer/tool.py can improve live detection and exploitation
#to disable the vulnerabilities: comment out app.include_router(vuln_router) in main.py

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import text
from sqlalchemy.orm import Session
from database import get_db
from auth import get_current_user
import models

#grouping all vulnerable endpoints under /api/vuln so the fuzzer can discover them
router = APIRouter(prefix="/api/vuln", tags=["Vulnerable Demo Endpoints"])


# 1. SQL INJECTION: Raw string interpolation inside SQL query
@router.get("/expenses/search") # exposed at GET /api/vuln/expenses/search?q=... with NO Depends(get_current_user)
def vuln_search_expenses(q: str = "", db: Session = Depends(get_db)):
    # Dynamically grab the first text column on Expense so the WHERE clause always matches models.py
    text_cols = [
        c.name
        for c in models.Expense.__table__.columns
        if str(c.type).startswith(("VARCHAR", "TEXT", "STRING"))
    ]
    search_col = text_cols[0] if text_cols else "id"

    raw_query = text(
        f"SELECT CAST(id AS CHAR), CAST({search_col} AS CHAR), '0', 'expense' "
        f"FROM expenses WHERE {search_col} LIKE '%{q}%'"
    )
    rows = db.execute(raw_query).fetchall()
    return [
        {"col0": str(r[0]), "col1": str(r[1]), "col2": str(r[2]), "col3": str(r[3])}
        for r in rows
    ]


# 2. IDOR (BOLA): Missing ownership check (any authenticated user can read any ID)
@router.get("/expenses/{expense_id}")
def vuln_get_expense(
    expense_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    expense = db.query(models.Expense).filter(models.Expense.id == expense_id).first()
    if not expense:
        raise HTTPException(status_code=404, detail="Expense not found")
    # Convert every column safely to str/int/float without crashing on None or datetime
    result = {}
    for col in expense.__table__.columns:
        val = getattr(expense, col.name)
        result[col.name] = val if isinstance(val, (int, float, bool)) or val is None else str(val)
    return result


# 3. BROKEN RBAC (BFLA): Missing manager role check on approval action
@router.patch("/expenses/{expense_id}/approve")
def vuln_approve_expense(
    expense_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    expense = db.query(models.Expense).filter(models.Expense.id == expense_id).first()
    if not expense:
        raise HTTPException(status_code=404, detail="Expense not found")
    expense.status = "approved"
    db.commit()
    db.refresh(expense)
    return {
        "id": int(expense.id),
        "status": str(expense.status),
        "approved_by": str(current_user.username),
    }
