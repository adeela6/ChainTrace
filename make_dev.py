from sqlalchemy import select

from app.config import Settings
from app.engine.keys import new_user_keys
from app.repository.database import make_engine, make_session_factory
from app.repository.models import User

settings = Settings()
engine = make_engine(settings.DATABASE_URL)
with make_session_factory(engine)() as db:
    user = db.scalar(select(User).where(User.username == "dev_analyst"))
    for key, value in new_user_keys(settings.CHAINTRACE_MASTER_KEY).items():
        setattr(user, key, value)
    db.commit()
print("keys added")