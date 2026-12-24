from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
db=SQLAlchemy()
def now(): return datetime.now(timezone.utc)
class User(db.Model):
    id=db.Column(db.Integer,primary_key=True); username=db.Column(db.String(32),unique=True,nullable=False,index=True); email=db.Column(db.String(254),unique=True,nullable=False,index=True); password_hash=db.Column(db.String(128),nullable=False); role=db.Column(db.String(16),nullable=False,default='user'); created_at=db.Column(db.DateTime(timezone=True),default=now,nullable=False); recovery_email=db.Column(db.String(254),unique=True,nullable=True,index=True); recovery_email_verified=db.Column(db.Boolean,nullable=False,default=False)
class Report(db.Model):
    id=db.Column(db.Integer,primary_key=True); user_id=db.Column(db.Integer,db.ForeignKey('user.id'),nullable=False,index=True); kind=db.Column(db.String(32),nullable=False,index=True); status=db.Column(db.String(32),nullable=False); summary=db.Column(db.String(240),nullable=False); details=db.Column(db.JSON,nullable=False,default=dict); created_at=db.Column(db.DateTime(timezone=True),default=now,nullable=False,index=True)
class SecurityEvent(db.Model):
    id=db.Column(db.Integer,primary_key=True); user_id=db.Column(db.Integer,db.ForeignKey('user.id'),nullable=True,index=True); event_type=db.Column(db.String(32),nullable=False,index=True); detail=db.Column(db.String(240),nullable=False); created_at=db.Column(db.DateTime(timezone=True),default=now,nullable=False,index=True)
class LoginGuard(db.Model):
    # The key is a one-way digest of normalized username + client address.
    key_hash=db.Column(db.String(64),primary_key=True); failures=db.Column(db.Integer,nullable=False,default=0); window_started=db.Column(db.Integer,nullable=False); locked_until=db.Column(db.Integer,nullable=False,default=0)
class PasswordResetToken(db.Model):
    __tablename__='password_reset_token'
    id=db.Column(db.Integer,primary_key=True)
    user_id=db.Column(db.Integer,db.ForeignKey('user.id',ondelete='CASCADE'),nullable=False,index=True)
    token_hash=db.Column(db.String(64),nullable=False,unique=True,index=True)
    created_at=db.Column(db.Integer,nullable=False)
    expires_at=db.Column(db.Integer,nullable=False,index=True)
    used_at=db.Column(db.Integer,nullable=True)
    revoked_at=db.Column(db.Integer,nullable=True)
class RecoveryEmailVerification(db.Model):
    __tablename__='recovery_email_verification'
    id=db.Column(db.Integer,primary_key=True)
    user_id=db.Column(db.Integer,db.ForeignKey('user.id',ondelete='CASCADE'),nullable=False,index=True)
    pending_email=db.Column(db.String(254),nullable=False)
    token_hash=db.Column(db.String(64),nullable=False,unique=True,index=True)
    created_at=db.Column(db.Integer,nullable=False)
    expires_at=db.Column(db.Integer,nullable=False,index=True)
    used_at=db.Column(db.Integer,nullable=True)
    revoked_at=db.Column(db.Integer,nullable=True)
