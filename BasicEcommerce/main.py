from fastapi import FastAPI, Depends, HTTPException, status, BackgroundTasks
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from passlib.context import CryptContext
from typing import Optional
from datetime import datetime, timedelta, timezone
import jwt, os
from itsdangerous import URLSafeTimedSerializer, SignatureExpired, BadSignature
from database import SessionLocal, engine, Base
from schemas import UserCreate, UserLogin, UserOut, UserResponse, ResetPasswordRequest, ResetPasswordConfirm,ProductBase,ProductCreate,ProductResponse,CartBase,CartCreate,CartItemOut
from models import User,Product,CartItem
from fastapi_mail import FastMail, MessageSchema, MessageType
from email_config import conf

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

Base.metadata.create_all(bind=engine)


SECRET_KEY: str = 'Xy7T8kH2jF6d9vQ3eM4pL1aZ0sB8uN6q'
DATABASE_URL: str = os.getenv("DATABASE_URL", "postgresql+psycopg://postgres:postgres@localhost:5432/mydb")
ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))
ALGORITHM = "HS256"

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")
serializer = URLSafeTimedSerializer(SECRET_KEY)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def get_user_by_username(db: Session, username: str) -> Optional[User]:
    return db.query(User).filter(User.username == username).first()

def get_user_by_email(db: Session, email: str) -> Optional[User]:
    return db.query(User).filter(User.email == email).first()

def create_user(db: Session, payload: UserCreate) -> User:
    hashed_pw = get_password_hash(payload.password)
    user = User(
        username=payload.username,
        email=payload.email,
        hashed_password=hashed_pw,
        is_verified=False
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return token


from fastapi_mail import FastMail, MessageSchema
from email_config import conf
from typing import List

async def send_email(to_email: str, subject: str, body: str):
    message = MessageSchema(
        subject=subject,
        recipients=[to_email],
        body=body,
        subtype="html"   # type: ignore
    )
    fm = FastMail(conf)
    await fm.send_message(message)

async def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username is None:
            raise credentials_exception
    except jwt.PyJWTError:
        raise credentials_exception
    user = get_user_by_username(db, username)
    if user is None:
        raise credentials_exception
    return user

async def get_current_active_user(current_user: User = Depends(get_current_user)) -> User:
    return current_user

@app.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register_user(payload: UserCreate, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    if get_user_by_username(db, payload.username):
        raise HTTPException(status_code=400, detail="Username already exists")
    if get_user_by_email(db, payload.email):
        raise HTTPException(status_code=400, detail="Email already registered")
    user = create_user(db, payload)

    token = serializer.dumps(user.email, salt="email-verify")
    verify_link = f"http://localhost:8000/verify-email/{token}"
    background_tasks.add_task(
        send_email,
        user.email,
        "Verify your account",
        f"Click here to verify your account: {verify_link}"
    )
    return user

@app.get("/verify-email/{token}")
def verify_email(token: str, db: Session = Depends(get_db)):
    try:
        email = serializer.loads(token, salt="email-verify", max_age=3600)  # 1 hour expiry
    except SignatureExpired:
        raise HTTPException(status_code=400, detail="Verification link expired")
    except BadSignature:
        raise HTTPException(status_code=400, detail="Invalid token")

    user = get_user_by_email(db, email)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.is_verified = True
    db.commit()
    return {"message": "Email verified successfully!"}

@app.post("/token")
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = get_user_by_username(db, form_data.username)
    if not user or not verify_password(form_data.password, str(user.hashed_password)):
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    if not user.is_verified:
        raise HTTPException(status_code=403, detail="Please verify your email first")
    access_token = create_access_token(data={"sub": user.username})
    return {"access_token": access_token, "token_type": "bearer"}

@app.get("/users/me", response_model=UserResponse)
def read_users_me(current_user: User = Depends(get_current_active_user)):
    return current_user

@app.post("/forgot-password")
def forgot_password(payload: ResetPasswordRequest, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    user = get_user_by_email(db, payload.email)
    if not user:
        raise HTTPException(status_code=404, detail="Email not found")

    token = serializer.dumps(user.email, salt="reset-password")
    reset_link = f"http://localhost:8000/reset-password/{token}"
    background_tasks.add_task(
        send_email,
        user.email,
        "Reset your password",
        f"Click here to reset your password: {reset_link}"
    )
    return {"message": "Password reset email sent"}

@app.post("/reset-password/{token}")
def reset_password(token: str, payload: ResetPasswordConfirm, db: Session = Depends(get_db)):
    try:
        email = serializer.loads(token, salt="reset-password", max_age=3600)
    except SignatureExpired:
        raise HTTPException(status_code=400, detail="Reset link expired")
    except BadSignature:
        raise HTTPException(status_code=400, detail="Invalid token")

    user = get_user_by_email(db, email)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.hashed_password = get_password_hash(payload.new_password)
    db.commit()
    return {"message": "Password reset successful"}

@app.post("/product/create")
async def create_product(product:ProductCreate,db:Session=Depends(get_db)):
    db_product=Product(**product.dict())
    db.add(db_product)
    db.commit()
    db.refresh(db_product)
    return db_product
@app.get("/product/all",response_model=List[ProductResponse])
async def get_products_all(db:Session=Depends(get_db)):
    return db.query(Product).all()
@app.get("/product/{product_id}",response_model=ProductResponse)
async def get_product_byid(product_id:int,db:Session=Depends(get_db)):
    db_product=db.query(Product).filter(Product.id==product_id).first()
    if db_product is None:
        raise HTTPException(status_code=404,detail="Product not found")
    return db_product
@app.put("/product/{product_id}",response_model=ProductResponse)
async def update_product(product_id:int,product:ProductCreate,db:Session=Depends(get_db)):
    db_product=db.query(Product).filter(Product.id==product_id).first()
    if db_product is None :
        raise HTTPException(status_code=404,detail="Product not found")
    for key,value in product.dict().items():
        setattr(db_product,key,value)
    db.commit()
    db.refresh(db_product)
    return db_product
@app.delete("/product/delete/{product_id}")
async def delete_product(product_id:int,db:Session=Depends(get_db)):
    db_product=db.query(Product).filter(Product.id==product_id).first()
    if db_product is None:
        raise HTTPException(status_code=404,detail="Product not found")
    db.delete(db_product)
    db.commit()
    return {"message":"Product deleted successfully"}
@app.post("/cart/add",response_model=CartItemOut)
async def add_to_cart(cart:CartBase,db:Session=Depends(get_db),current_user:User=Depends(get_current_active_user)):
    db_cart=CartItem(user_id=current_user.id,product_id=cart.product_id,quantity=cart.quantity)
    db.add(db_cart)
    db.commit()
    db.refresh(db_cart)
    return db_cart
@app.get("/cart/all",response_model=List[CartItemOut])
async def get_all_cart(db:Session=Depends(get_db),current_user:User=Depends(get_current_active_user)):
    return db.query(CartItem).filter(CartItem.user_id==current_user.id).all()
@app.put('/cart/update/{cart_id}',response_model=CartItemOut)
async def update_cart(cart_id:int,cart:CartBase,db:Session=Depends(get_db),current_user:User=Depends(get_current_active_user)):
    db_cart=db.query(CartItem).filter(CartItem.id==cart_id).first()
    if db_cart is None:
        raise HTTPException(status_code=404,detail="Cart item not found")
    for key,value in cart.dict().items():
        setattr(db_cart,key,value)
    db.commit()
    db.refresh(db_cart)
    return db_cart
@app.delete("/cart/delete/{cart_id}")
async def delete_cart(cart_id:int,db:Session=Depends(get_db),current_user:User=Depends(get_current_active_user)):
    db_cart=db.query(CartItem).filter(CartItem.id==cart_id).first()
    if db_cart is None:
        raise HTTPException(status_code=404,detail="Cart item not found")
    db.delete(db_cart)
    db.commit()
    return {"message":"Cart item deleted successfully"}
    