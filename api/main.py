import os
from typing import List
from fastapi import Depends, FastAPI, HTTPException, Path, Request, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from vuln_routes import router as vuln_router
import auth
import models
import schemas
from database import engine, get_db

# Automatically create MySQL tables on startup
models.Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="Corporate Expense & Procurement REST API",
    description="ITC 4247 Secure Software Development REST Web Service",
    version="1.0.0",
)

FRONTEND_DIR = "/app/frontend"
if os.path.isdir(FRONTEND_DIR):
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")

@app.get("/", include_in_schema=False)
@app.get("/login", include_in_schema=False)
@app.get("/register", include_in_schema=False)
@app.get("/user", include_in_schema=False)
@app.get("/manager", include_in_schema=False)
@app.get("/expenses/{expense_id}", include_in_schema=False)
def serve_ui():
    index_path = os.path.join(FRONTEND_DIR, "index.html")
    if os.path.isfile(index_path):
        return FileResponse(index_path)
    raise HTTPException(status_code=404, detail="Frontend files not found in /app/frontend")

# Intentionally vulnerable demonstration routes (/api/vuln/*) for fuzzer testing
# Comment out this single line to run the API and get 13/13 fuzzer PASS
app.include_router(vuln_router)

# Global exception handler so unhandled crashes never leak stack traces
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred."},
    )


# --- AUTHENTICATION ENDPOINTS ---

# Creating an account
@app.post("/api/auth/register", response_model=schemas.UserOut, status_code=status.HTTP_201_CREATED)
def register_user(user_data: schemas.UserRegister, db: Session = Depends(get_db)):
    # Checks if the username already exists
    existing = db.query(models.User).filter(models.User.username == user_data.username).first()
    if existing:
        raise HTTPException(status_code=400, detail="Username is already taken")

    new_user = models.User(
        username=user_data.username,
        password_hash=auth.hash_password(user_data.password),
        role=user_data.role,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user

# Authenticating credentials and obtaining JWT
@app.post("/api/auth/login", response_model=schemas.TokenOut)
def login_user(credentials: schemas.UserLogin, db: Session = Depends(get_db)):
    # Neutralizes SQL injection attempts such as "' OR '1'='1' --"
    user = db.query(models.User).filter(models.User.username == credentials.username).first()
    # Verify both user existence and password match using a generic error message (prevents user enumeration)
    if not user or not auth.verify_password(credentials.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = auth.create_access_token(user_id=user.id, role=user.role)
    return {"access_token": token, "token_type": "bearer"}

# Returning logged-in user's account information, must have verified JWT
@app.get("/api/users/me", response_model=schemas.UserOut)
def read_current_user(current_user: models.User = Depends(auth.get_current_user)):
    return current_user


# --- EXPENSE RESOURCE ENDPOINTS ---

# Logged-in users can submit a new expense
@app.post("/api/expenses", response_model=schemas.ExpenseOut, status_code=status.HTTP_201_CREATED)
def create_expense(
    expense_data: schemas.ExpenseCreate,
    current_user: models.User = Depends(auth.get_current_user),
    db: Session = Depends(get_db),
):
    new_expense = models.Expense(
        owner_id=current_user.id,
        amount=expense_data.amount,
        category=expense_data.category,
        description=expense_data.description,
    )
    db.add(new_expense)
    db.commit()
    db.refresh(new_expense)
    return new_expense

# Lists expenses
@app.get("/api/expenses", response_model=List[schemas.ExpenseOut])
def list_expenses(
    current_user: models.User = Depends(auth.get_current_user),
    db: Session = Depends(get_db),
):
    # Managers view all company expenses; employees only view their own
    if current_user.role == "manager":
        return db.query(models.Expense).all()
    return db.query(models.Expense).filter(models.Expense.owner_id == current_user.id).all()

# Specific expense details, using id
@app.get("/api/expenses/{expense_id}", response_model=schemas.ExpenseOut)
def get_expense_by_id(
    expense_id: int = Path(..., gt=0, description="Positive integer ID"),
    current_user: models.User = Depends(auth.get_current_user),
    db: Session = Depends(get_db),
):
    expense = db.query(models.Expense).filter(models.Expense.id == expense_id).first()
    if not expense:
        raise HTTPException(status_code=404, detail="Expense record not found")

    # Prevent IDOR (Insecure Direct Object Reference)
    if current_user.role != "manager" and expense.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="Not authorized to view this expense")

    return expense

# Manager-only endpoint: approve or reject an expense
@app.patch("/api/expenses/{expense_id}/status", response_model=schemas.ExpenseOut)
def update_expense_status(
    status_update: schemas.ExpenseStatusUpdate,
    expense_id: int = Path(..., gt=0),
    manager: models.User = Depends(auth.require_manager),
    db: Session = Depends(get_db),
):
    expense = db.query(models.Expense).filter(models.Expense.id == expense_id).first()
    if not expense:
        raise HTTPException(status_code=404, detail="Expense record not found")

    expense.status = status_update.status
    db.commit()
    db.refresh(expense)
    return expense

# Manager-only endpoint: deleting an expense record
@app.delete("/api/expenses/{expense_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_expense(
    expense_id: int = Path(..., gt=0),
    manager: models.User = Depends(auth.require_manager),
    db: Session = Depends(get_db),
):
    expense = db.query(models.Expense).filter(models.Expense.id == expense_id).first()
    if not expense:
        raise HTTPException(status_code=404, detail="Expense record not found")

    db.delete(expense)
    db.commit()
    return None