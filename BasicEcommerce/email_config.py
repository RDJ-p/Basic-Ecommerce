from fastapi_mail import ConnectionConfig
from pydantic import SecretStr

conf = ConnectionConfig(
    MAIL_USERNAME="",  # 
    MAIL_PASSWORD=SecretStr(""),  
    MAIL_FROM="noreply@example.com",
    MAIL_PORT=2525,
    MAIL_SERVER="smtp.mailtrap.io",
    MAIL_STARTTLS=True,
    MAIL_SSL_TLS=False,
    USE_CREDENTIALS=True,
    VALIDATE_CERTS=True
)
