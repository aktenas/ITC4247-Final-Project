from datetime import datetime
from pydantic import BaseModel, Field


#schema for POST /api/auth/register
class UserRegister(BaseModel):
    #require alphanumeric/underscore usernames between 3 and 50 characters
    username: str = Field(..., min_length=3, max_length=50, pattern="^[a-zA-Z0-9_]+$")
    #require minimum 8 characters and maximum 72
    password: str = Field(..., min_length=8, max_length=72)
    #two roles only: employee and manager
    role: str = Field(default="employee", pattern="^(employee|manager)$")


#schema for POST /api/auth/login
class UserLogin(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=1, max_length=72)


#output schema returned by /api/auth/register and /api/users/me
class UserOut(BaseModel):
    id: int
    username: str
    role: str

    class Config:
        from_attributes = True


#output schema returned on successful POST /api/auth/login
class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"

#input schema for POST /api/expenses
class ExpenseCreate(BaseModel):
    #rejects negative numbers, zero, non-numeric strings, and extreme amounts (> 100,000) with HTTP 422
    amount: float = Field(..., gt=0, le=100000, description="Must be a positive amount")
    #restrics category and description character length
    category: str = Field(..., min_length=2, max_length=50, pattern="^[a-zA-Z0-9 _-]+$")
    description: str = Field(..., min_length=3, max_length=255)

#input schema for PATCH /api/expenses/{expense_id}/status (manager-only)
class ExpenseStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(APPROVED|REJECTED)$")

#output schema representing a complete Expense record returned to authorized callers
class ExpenseOut(BaseModel):
    id: int
    owner_id: int
    amount: float
    category: str
    description: str
    status: str
    created_at: datetime

    class Config:
        from_attributes = True
