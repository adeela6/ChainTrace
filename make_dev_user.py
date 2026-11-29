from app.api.security import hash_password
from app.config import Settings
from app.repository.database import init_db, make_engine, make_session_factory
from app.repository.models import User

settings = Settings()
engine = make_engine(settings.DATABASE_URL)
init_db(engine)
with make_session_factory(engine)() as db:
    #db.add(User(username="dev_admin", password_hash=hash_password("dev-password-123"), role="admin"))
    db.add(User(username="dev_analyst", password_hash=hash_password("dev-password-123"), role="analyst"))
    db.commit()
print("created dev_admin")

