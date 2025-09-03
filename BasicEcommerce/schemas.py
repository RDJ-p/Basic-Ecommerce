from pydantic import BaseModel, EmailStr
from typing import Optional

# User Schemas
class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str 


class UserResponse(BaseModel):
    id: int
    username: str
    email: EmailStr
    is_verified: bool  

    class Config:
        from_attributes = True  


class UserLogin(BaseModel):
    username: str
    password: str


class UserOut(BaseModel):
    id: int
    username: str
    email: Optional[EmailStr] = None

    class Config:
        from_attributes = True  


# Auth Helpers
class ResetPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordConfirm(BaseModel):
    new_password: str

class ProductBase(BaseModel):
    name: str
    description: str
    price: float
    stock: int

class ProductCreate(ProductBase):
    pass

class ProductResponse(ProductBase):
    id: int

    class Config:
        from_attributes = True


class CartBase(BaseModel):
    product_id: int
    quantity: int

class CartCreate(CartBase):
    pass

class CartItemOut(CartBase):
    id: int
    user_id: int

    class Config:
        from_attributes = True
