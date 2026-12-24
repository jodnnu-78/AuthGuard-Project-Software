import re, time, secrets, hashlib
from functools import wraps
import bcrypt
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from flask import Flask, render_template, redirect, url_for, request, session, flash, abort, make_response, jsonify
from flask_wtf.csrf import CSRFProtect
from flask_session import Session
from flask_migrate import Migrate
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy import func
from .models import db, User, Report, SecurityEvent, LoginGuard, PasswordResetToken, RecoveryEmailVerification
from .config import Config
from .security import password_strength, analyze_url
from .url_threat import analyze_url_ml, compare_url_assessments
from .email_analyzer import normalize_email_fields, analyze_email
from .password_reset import mail_is_configured, send_password_reset_email, send_recovery_verification_email
from .simulation_engine import ATTACKS, initial_details, step as simulation_step, finish as finish_simulation, finalize_report
from . import simulation_sql
from . import simulation_xss
from . import simulation_csrf
from .ai_assistant import AssistantError, build_context, build_verified_data, context_for_reply, message_for_reply, configured as assistant_configured, configuration_error as assistant_configuration_error, generate_reply, validate_contextual_reply, validate_history

def create_app(test_config=None):
    app=Flask(__name__); app.config.from_object(Config)
    if test_config: app.config.update(test_config)
    def localtime(value, fmt='%Y-%m-%d %H:%M'):
        if value is None: return ''
        if value.tzinfo is None: value=value.replace(tzinfo=timezone.utc)
        return value.astimezone(ZoneInfo(app.config['APP_TIMEZONE'])).strftime(fmt)
    app.jinja_env.filters['localtime']=localtime
    session_table=app.config.get('SESSION_SQLALCHEMY_TABLE','server_sessions')
    app.config.update(SESSION_TYPE='sqlalchemy',SESSION_SQLALCHEMY=db,SESSION_SQLALCHEMY_TABLE=session_table,SESSION_USE_SIGNER=False,SESSION_PERMANENT=True,SESSION_CLEANUP_N_REQUESTS=100)
    db.init_app(app); Session(app); Migrate(app,db); CSRFProtect(app); limiter=Limiter(get_remote_address,app=app,default_limits=[],storage_uri=app.config['RATELIMIT_STORAGE_URI'])
    def auth(fn):
        @wraps(fn)
        def w(*a,**k):
            if not session.get('uid'): return redirect(url_for('login'))
            if not db.session.get(User,session['uid']):
                session.clear()
                return redirect(url_for('login'))
            return fn(*a,**k)
        return w
    def admin():
        if session.get('role')!='admin': abort(403)
    def save(kind,status,summary,details): db.session.add(Report(user_id=session['uid'],kind=kind,status=status,summary=summary,details=details))
    def ev(kind,text,uid=None): db.session.add(SecurityEvent(user_id=uid if uid is not None else session.get('uid'),event_type=kind,detail=text))
    @app.after_request
    def headers(r):
        r.headers['X-Content-Type-Options']='nosniff'; r.headers['X-Frame-Options']='DENY'; r.headers.setdefault('Referrer-Policy','strict-origin-when-cross-origin'); r.headers['Content-Security-Policy']="default-src 'self'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'"
        if request.path=='/api/assistant/chat': r.headers['Cache-Control']='no-store, private'
        return r
    @app.route('/')
    def home(): return redirect(url_for('dashboard') if session.get('uid') else url_for('login'))
    @app.route('/register',methods=['GET','POST'])
    @limiter.limit('8 per hour')
    def register():
        if session.get('uid'): return redirect(url_for('dashboard'))
        if request.method=='POST':
            n=request.form.get('username','').strip(); e=request.form.get('email','').strip().lower(); p=request.form.get('password',''); strength=password_strength(p)
            if len(p.encode())>72: flash('Password must be 72 UTF-8 bytes or fewer.','error')
            elif not (3<=len(n)<=32 and n.replace('_','').isalnum() and re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',e) and len(e)<=254): flash('Enter a valid username and email.','error')
            elif User.query.filter(func.lower(User.username)==n.lower()).first(): flash('Username already in use.','error')
            elif User.query.filter_by(email=e).first(): flash('Email already registered.','error')
            elif strength['level']!='Strong': flash('Choose a stronger password. '+' '.join(strength['issues']),'error')
            else:
                u=User(username=n,email=e,password_hash=bcrypt.hashpw(p.encode(),bcrypt.gensalt()).decode()); db.session.add(u); db.session.flush(); ev('registration','Account registered',u.id); db.session.commit(); flash('Account created. Sign in to continue.','success'); return redirect(url_for('login'))
        return render_template('auth.html',mode='register')
    @app.route('/login',methods=['GET','POST'])
    @limiter.limit('10 per minute')
    def login():
        if session.get('uid'): return redirect(url_for('dashboard'))
        if request.method=='POST':
            n=request.form.get('username','').strip(); p=request.form.get('password',''); now=int(time.time()); raw_key=f'{get_remote_address()}\0{n.casefold()}'.encode(); key=hashlib.sha256(raw_key).hexdigest(); guard=db.session.get(LoginGuard,key)
            if guard and guard.locked_until>now:
                user=User.query.filter(func.lower(User.username)==n.lower()).first(); ev('login_restricted','Temporary login restriction after repeated failures',user.id if user else None)
                if user: db.session.add(Report(user_id=user.id,kind='authentication',status='Restricted',summary='Temporary sign-in restriction applied',details={'reason':'Five failed sign-ins within ten minutes'}))
                db.session.commit(); flash(f'Temporarily restricted after repeated failed sign-ins. Try again in {max(1,(guard.locked_until-now+59)//60)} minute(s).','error'); return render_template('auth.html',mode='login')
            if guard and (guard.window_started+600<=now or (guard.locked_until and guard.locked_until<=now)): guard.failures=0; guard.locked_until=0; guard.window_started=now
            if len(p.encode())>72: bad=True
            else: bad=False
            u=User.query.filter(func.lower(User.username)==n.lower()).first()
            if bad or not u or not bcrypt.checkpw(p.encode(),u.password_hash.encode()):
                if not guard: guard=LoginGuard(key_hash=key,failures=0,window_started=now); db.session.add(guard)
                guard.failures+=1
                if guard.failures>=5: guard.locked_until=now+180
                ev('login_failed','Failed sign-in attempt',u.id if u else None)
                if u: db.session.add(Report(user_id=u.id,kind='authentication',status='Failed',summary='Failed sign-in attempt',details={}))
                db.session.commit(); flash('Temporarily restricted for three minutes after this failure.' if guard.locked_until>now else 'Sign-in failed. Check your details.','error')
            else:
                if guard: db.session.delete(guard)
                session.clear(); session.update(uid=u.id,name=u.username,role=u.role); session.permanent=True; app.session_interface.regenerate(session); ev('login_success','Successful sign-in'); save('authentication','Success','Successful sign-in',{}); db.session.commit(); return redirect(url_for('dashboard'))
        return render_template('auth.html',mode='login')
    @app.route('/forgot-password',methods=['GET','POST'])
    @limiter.limit('5 per hour',methods=['POST'])
    def forgot_password():
        mail_ready=mail_is_configured(app.config)
        if request.method=='POST':
            email=request.form.get('email','').strip().lower()
            if len(email)>254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email):
                return render_template('forgot_password.html',error='Enter a valid email address.',mail_ready=mail_ready),400
            if mail_ready:
                user=User.query.filter_by(email=email).first()
                if user:
                    now=int(time.time())
                    token=secrets.token_urlsafe(32)
                    token_hash=hashlib.sha256(token.encode('ascii')).hexdigest()
                    try:
                        PasswordResetToken.query.filter_by(
                            user_id=user.id,used_at=None,revoked_at=None,
                        ).update({'revoked_at':now},synchronize_session=False)
                        db.session.add(PasswordResetToken(
                            user_id=user.id,token_hash=token_hash,created_at=now,
                            expires_at=now+app.config['PASSWORD_RESET_TOKEN_TTL_SECONDS'],
                        ))
                        db.session.flush()
                        send_password_reset_email(
                            app.config,email,token,
                            ttl_minutes=max(1,app.config['PASSWORD_RESET_TOKEN_TTL_SECONDS']//60),
                        )
                        db.session.commit()
                    except Exception:
                        db.session.rollback()
                        app.logger.error('Password reset email delivery failed.')
            flash('If an account with that email address exists, a reset link will be sent. If you do not receive one, check the address or contact the site administrator.','success')
            return redirect(url_for('forgot_password'))
        return render_template('forgot_password.html',mail_ready=mail_ready)
    @app.route('/reset-password',methods=['GET','POST'])
    @limiter.limit('10 per minute',methods=['POST'])
    def reset_password():
        if request.method=='GET':
            response=make_response(render_template('reset_password.html',can_reset=False))
        else:
            token=request.form.get('token','')
            token_valid=bool(re.fullmatch(r'[A-Za-z0-9_-]{43}',token))
            token_hash=hashlib.sha256(token.encode('ascii')).hexdigest() if token_valid else ''
            now=int(time.time())
            reset=PasswordResetToken.query.filter_by(
                token_hash=token_hash,used_at=None,revoked_at=None,
            ).filter(PasswordResetToken.expires_at>now).first() if token_valid else None
            if not reset:
                response=make_response(render_template(
                    'reset_password.html',can_reset=False,
                    error='This reset link is invalid or expired. Request a new link to continue.',
                ),400)
            else:
                password=request.form.get('password','')
                confirmation=request.form.get('confirmation','')
                error=None
                if len(password.encode('utf-8'))>72:
                    error='Password must be 72 UTF-8 bytes or fewer.'
                elif password!=confirmation:
                    error='The password entries do not match.'
                elif password_strength(password)['level']!='Strong':
                    error='Choose a stronger password with at least 12 characters, mixed case, a number, and a symbol.'
                if error:
                    response=make_response(render_template(
                        'reset_password.html',can_reset=True,token=token,error=error,
                    ),400)
                else:
                    consumed=PasswordResetToken.query.filter_by(
                        id=reset.id,used_at=None,revoked_at=None,
                    ).filter(PasswordResetToken.expires_at>now).update(
                        {'used_at':now},synchronize_session=False,
                    )
                    user=db.session.get(User,reset.user_id) if consumed else None
                    if not consumed or not user:
                        db.session.rollback()
                        response=make_response(render_template(
                            'reset_password.html',can_reset=False,
                            error='This reset link is invalid or expired. Request a new link to continue.',
                        ),400)
                    else:
                        user.password_hash=bcrypt.hashpw(password.encode('utf-8'),bcrypt.gensalt()).decode()
                        PasswordResetToken.query.filter(
                            PasswordResetToken.user_id==user.id,
                            PasswordResetToken.id!=reset.id,
                            PasswordResetToken.used_at.is_(None),
                            PasswordResetToken.revoked_at.is_(None),
                        ).update({'revoked_at':now},synchronize_session=False)
                        db.session.add(SecurityEvent(
                            user_id=user.id,event_type='password_reset',
                            detail='Password reset completed using an email link',
                        ))
                        db.session.commit()
                        if session.get('uid')==user.id:
                            session.clear()
                        flash('Password updated. Sign in with your new password.','success')
                        return redirect(url_for('login'))
        response.headers['Cache-Control']='no-store'
        response.headers['Referrer-Policy']='no-referrer'
        response.headers['X-Robots-Tag']='noindex, nofollow'
        return response
    @app.route('/verify-recovery-email',methods=['GET','POST'])
    @limiter.limit('8 per minute',methods=['POST'])
    def verify_recovery_email():
        if request.method=='GET':
            response=make_response(render_template('verify_recovery_email.html',can_verify=False))
        else:
            token=request.form.get('token','')
            token_valid=bool(re.fullmatch(r'[A-Za-z0-9_-]{43}',token))
            token_hash=hashlib.sha256(token.encode('ascii')).hexdigest() if token_valid else ''
            now=int(time.time())
            verification=RecoveryEmailVerification.query.filter_by(
                token_hash=token_hash,used_at=None,revoked_at=None,
            ).filter(RecoveryEmailVerification.expires_at>now).first() if token_valid else None
            if not verification:
                response=make_response(render_template(
                    'verify_recovery_email.html',can_verify=False,
                    error='This verification link is invalid or expired. Request a new one from Account Settings.',
                ),400)
            else:
                user=db.session.get(User,verification.user_id)
                conflict=User.query.filter(
                    func.lower(User.recovery_email)==verification.pending_email.lower(),
                    User.id!=verification.user_id,
                ).first()
                if not user or conflict:
                    verification.revoked_at=now
                    db.session.commit()
                    response=make_response(render_template(
                        'verify_recovery_email.html',can_verify=False,
                        error='This address could not be verified. Return to Account Settings to request another link.',
                    ),400)
                else:
                    consumed=RecoveryEmailVerification.query.filter_by(
                        id=verification.id,used_at=None,revoked_at=None,
                    ).filter(RecoveryEmailVerification.expires_at>now).update(
                        {'used_at':now},synchronize_session=False,
                    )
                    if not consumed:
                        db.session.rollback()
                        response=make_response(render_template(
                            'verify_recovery_email.html',can_verify=False,
                            error='This verification link is invalid or expired. Request a new one from Account Settings.',
                        ),400)
                    else:
                        user.recovery_email=verification.pending_email
                        user.recovery_email_verified=True
                        RecoveryEmailVerification.query.filter(
                            RecoveryEmailVerification.user_id==user.id,
                            RecoveryEmailVerification.id!=verification.id,
                            RecoveryEmailVerification.used_at.is_(None),
                            RecoveryEmailVerification.revoked_at.is_(None),
                        ).update({'revoked_at':now},synchronize_session=False)
                        db.session.commit()
                        flash('Recovery email verified.','success')
                        if session.get('uid')==user.id:
                            return redirect(url_for('account_settings'))
                        return redirect(url_for('login'))
        response.headers['Cache-Control']='no-store'
        response.headers['Referrer-Policy']='no-referrer'
        response.headers['X-Robots-Tag']='noindex, nofollow'
        return response
    @app.route('/account-settings')
    @auth
    def account_settings():
        uid=session['uid']
        user=db.session.get(User,uid)
        now=int(time.time())
        pending=RecoveryEmailVerification.query.filter_by(
            user_id=uid,used_at=None,revoked_at=None,
        ).filter(RecoveryEmailVerification.expires_at>now).order_by(
            RecoveryEmailVerification.created_at.desc(),
        ).first()
        return render_template(
            'account_settings.html',user=user,pending_recovery_email=pending.pending_email if pending else None,
            mail_ready=mail_is_configured(app.config),
        )
    @app.post('/account-settings/profile')
    @auth
    @limiter.limit('10 per minute')
    def update_profile():
        uid=session['uid']
        user=db.session.get(User,uid)
        username=request.form.get('username','').strip()
        email=request.form.get('email','').strip().lower()
        if not (3<=len(username)<=32 and username.replace('_','').isalnum() and
                len(email)<=254 and re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email)):
            flash('Enter a valid username and email address.','error')
        elif User.query.filter(User.id!=uid,func.lower(User.username)==username.lower()).first():
            flash('That username is already in use.','error')
        elif User.query.filter(User.id!=uid,func.lower(User.email)==email).first():
            flash('That email address is already in use.','error')
        else:
            user.username=username
            user.email=email
            session['name']=username
            db.session.commit()
            flash('Profile information updated.','success')
        return redirect(url_for('account_settings'))
    @app.post('/account-settings/recovery-email')
    @auth
    @limiter.limit('3 per hour')
    def request_recovery_email_verification():
        uid=session['uid']
        user=db.session.get(User,uid)
        email=request.form.get('recovery_email','').strip().lower()
        if len(email)>254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email):
            flash('Enter a valid recovery email address.','error')
        elif email==user.recovery_email and user.recovery_email_verified:
            flash('This recovery email is already verified.','success')
        elif User.query.filter(
            User.id!=uid,func.lower(User.recovery_email)==email,
        ).first():
            flash('That recovery email is already in use.','error')
        elif not mail_is_configured(app.config):
            flash('Email verification is unavailable until the site administrator configures SMTP.','error')
        else:
            now=int(time.time())
            token=secrets.token_urlsafe(32)
            try:
                RecoveryEmailVerification.query.filter_by(
                    user_id=uid,used_at=None,revoked_at=None,
                ).update({'revoked_at':now},synchronize_session=False)
                db.session.add(RecoveryEmailVerification(
                    user_id=uid,pending_email=email,
                    token_hash=hashlib.sha256(token.encode('ascii')).hexdigest(),
                    created_at=now,expires_at=now+app.config['RECOVERY_EMAIL_VERIFICATION_TTL_SECONDS'],
                ))
                db.session.flush()
                send_recovery_verification_email(
                    app.config,email,token,
                    ttl_hours=max(1,app.config['RECOVERY_EMAIL_VERIFICATION_TTL_SECONDS']//3600),
                )
                db.session.commit()
                flash('A verification link was sent to the recovery email address.','success')
            except Exception:
                db.session.rollback()
                app.logger.error('Recovery email verification delivery failed.')
                flash('The verification email could not be sent. Check mail configuration and try again.','error')
        return redirect(url_for('account_settings'))
    @app.post('/account-settings/password')
    @auth
    @limiter.limit('5 per hour')
    def change_password():
        user=db.session.get(User,session['uid'])
        current=request.form.get('current_password','')
        password=request.form.get('new_password','')
        confirmation=request.form.get('confirmation','')
        if len(current.encode('utf-8'))>72 or not bcrypt.checkpw(current.encode('utf-8'),user.password_hash.encode()):
            flash('Current password is incorrect.','error')
        elif len(password.encode('utf-8'))>72:
            flash('New password must be 72 UTF-8 bytes or fewer.','error')
        elif password!=confirmation:
            flash('New password entries do not match.','error')
        elif password_strength(password)['level']!='Strong':
            flash('Choose a stronger password with at least 12 characters, mixed case, a number, and a symbol.','error')
        else:
            user.password_hash=bcrypt.hashpw(password.encode('utf-8'),bcrypt.gensalt()).decode()
            now=int(time.time())
            PasswordResetToken.query.filter_by(
                user_id=user.id,used_at=None,revoked_at=None,
            ).update({'revoked_at':now},synchronize_session=False)
            db.session.add(SecurityEvent(
                user_id=user.id,event_type='password_changed',detail='Password changed from Account Settings',
            ))
            db.session.commit()
            flash('Password changed successfully.','success')
        return redirect(url_for('account_settings'))
    @app.post('/account-settings/delete')
    @auth
    @limiter.limit('3 per hour')
    def delete_account():
        uid=session['uid']
        user=db.session.get(User,uid)
        password=request.form.get('current_password','')
        if request.form.get('confirm_delete')!='yes':
            flash('Confirm that you understand this deletion is permanent.','error')
        elif len(password.encode('utf-8'))>72 or not bcrypt.checkpw(password.encode('utf-8'),user.password_hash.encode()):
            flash('Current password is incorrect.','error')
        else:
            Report.query.filter_by(user_id=uid).delete(synchronize_session=False)
            SecurityEvent.query.filter_by(user_id=uid).delete(synchronize_session=False)
            PasswordResetToken.query.filter_by(user_id=uid).delete(synchronize_session=False)
            RecoveryEmailVerification.query.filter_by(user_id=uid).delete(synchronize_session=False)
            db.session.delete(user)
            db.session.commit()
            session.clear()
            return redirect(url_for('login'))
        return redirect(url_for('account_settings'))
    @app.post('/logout')
    def logout():
        ev('logout','User signed out'); db.session.commit(); session.clear(); return redirect(url_for('login'))
    @app.route('/dashboard')
    @auth
    def dashboard():
        uid=session['uid']
        stats={
            'success':SecurityEvent.query.filter_by(user_id=uid,event_type='login_success').count(),
            'failed':SecurityEvent.query.filter_by(user_id=uid,event_type='login_failed').count(),
            'simulations':Report.query.filter_by(user_id=uid,kind='simulation').count(),
            'checks':Report.query.filter_by(user_id=uid,kind='url').count(),
        }
        recent=Report.query.filter_by(user_id=uid).order_by(Report.created_at.desc()).limit(8).all()
        events=SecurityEvent.query.filter_by(user_id=uid).order_by(SecurityEvent.created_at.desc()).limit(8).all()
        last=SecurityEvent.query.filter_by(user_id=uid,event_type='login_success').order_by(SecurityEvent.created_at.desc()).first()
        today=datetime.now(timezone.utc).date()
        daily_counts={}
        for report in Report.query.filter_by(user_id=uid).order_by(Report.created_at.desc()).limit(1000).all():
            report_day=report.created_at.date()
            if (today-timedelta(days=6))<=report_day<=today:
                daily_counts[report_day.isoformat()]=daily_counts.get(report_day.isoformat(),0)+1
        timeline=[
            {'label':(today-timedelta(days=offset)).strftime('%a'), 'date':(today-timedelta(days=offset)).strftime('%b %d'),
             'count':daily_counts.get((today-timedelta(days=offset)).isoformat(),0)}
            for offset in range(6,-1,-1)
        ]
        breakdown=[
            {'label':label,'count':Report.query.filter_by(user_id=uid,kind=kind).count()}
            for kind,label in [('password','Password checks'),('simulation','Simulations'),('phishing','Phishing exercises'),('url','URL checks'),('email_analysis','Email analyses')]
        ]
        quick_result=session.pop('dashboard_url_result',None)
        return render_template('dashboard.html',stats=stats,recent=recent,events=events,last=last,timeline=timeline,breakdown=breakdown,quick_result=quick_result)
    @app.route('/password',methods=['GET','POST'])
    @auth
    def password():
        result=None
        if request.method=='POST': result=password_strength(request.form.get('password','')); save('password',result['level'],'Password strength assessed',{'level':result['level'],'issues':result['issues']}); db.session.commit()
        return render_template('tool.html',tool='password',result=result)
    @app.route('/url',methods=['GET','POST'])
    @auth
    def url_check():
        result=None
        ml_result=None
        comparison=None
        if request.method=='POST':
            submitted_url=request.form.get('url','')
            result=analyze_url(submitted_url)
            ml_result=analyze_url_ml(submitted_url)
            comparison=compare_url_assessments(result,ml_result)
            report_result={**result,'ml_analysis':ml_result,'comparison':comparison}
            save('url',result['risk'],'URL risk assessment',report_result)
            ev('url_check','URL assessment completed')
            db.session.commit()
            if request.form.get('return_to')=='dashboard':
                session['dashboard_url_result']=result
                return redirect(url_for('dashboard'))
        return render_template('tool.html',tool='url',result=result,ml_result=ml_result,comparison=comparison)
    @app.route('/simulation',methods=['GET','POST'])
    @auth
    def simulation():
        result=None
        samples={
            'weak':('Weak Password','demo2024',['123456','password','demo2024']),
            'medium':('Medium Password','C0ffee!42',['123456','password','demo2024','C0ffee!42']),
            'strong':('Strong Password','River!Cloud#91',['123456','password','demo2024','C0ffee!42','Welcome1!']),
        }
        if request.method=='POST':
            scenario=request.form.get('scenario','')
            if scenario not in samples:
                flash('Choose one of the listed sample difficulty levels.','error')
                return render_template('tool.html',tool='simulation',result=None),400
            difficulty,target,guesses=samples[scenario]
            start=time.perf_counter()
            attempts=0
            found=False
            for guess in guesses[:5]:
                attempts+=1
                if secrets.compare_digest(guess,target):
                    found=True
                    break
            elapsed=round((time.perf_counter()-start)*1000,3)
            result={
                'attempts':attempts,'elapsed_ms':elapsed,'cracked':found,
                'scenario':scenario,'difficulty':difficulty,
                'status':'Sample discovered' if found else 'Not discovered in the limited list',
                'note':('The weak sample appeared near the beginning of a short, predictable list.' if scenario=='weak'
                    else 'The medium sample took more guesses because it combines character types.'
                    if scenario=='medium'
                    else 'The strong sample was not included in the five fixed guesses. A longer unique password is less likely to match a tiny list.'),
            }
            save('simulation','Discovered' if found else 'Not discovered','Controlled internal simulation',result)
            ev('simulation','Controlled sample simulation completed')
            db.session.commit()
        return render_template('tool.html',tool='simulation',result=result)
    def owned_simulation(report_id):
        report=Report.query.filter_by(id=report_id,user_id=session['uid'],kind='simulation').first()
        if not report or not isinstance(report.details,dict) or report.details.get('version')!=1:
            abort(404)
        return report
    def persist_simulation(report, details):
        report.details=details
        state=details['status']
        report.status={'running':'Running','paused':'Paused','completed':'Completed','stopped':'Stopped','reset':'Reset'}.get(state,'Stopped')
        if details.get('scenario_type')=='sql_injection':
            report.summary=f"SQL Injection · {simulation_sql.SCENARIOS[details['config']['sql_scenario']]['name']}"
        elif details.get('scenario_type')=='xss':
            report.summary=f"XSS · {simulation_xss.SCENARIOS[details['config']['xss_scenario']]['name']}"
        elif details.get('scenario_type')=='csrf':
            report.summary=f"CSRF · {simulation_csrf.SCENARIOS[details['config']['csrf_scenario']]['name']}"
        else:
            report.summary=f"Advanced {ATTACKS[details['config']['attack_type']]['name']} simulation"
        if state!='running':
            if details.get('scenario_type')=='sql_injection': simulation_sql.finalize_report(details)
            elif details.get('scenario_type')=='xss': simulation_xss.finalize_report(details)
            elif details.get('scenario_type')=='csrf': simulation_csrf.finalize_report(details)
            else: finalize_report(details)
            report.details=details
    @app.post('/simulation/start')
    @auth
    @limiter.limit('8 per minute')
    def simulation_start():
        payload=request.get_json(silent=True)
        payload=payload if isinstance(payload,dict) else {}
        attack_type=payload.get('attack_type')
        profile=payload.get('password_profile')
        target_mode=payload.get('target_mode')
        defense_mode=payload.get('defense_mode')
        speed=payload.get('speed')
        max_failed_attempts=payload.get('max_failed_attempts')
        execution_mode=payload.get('execution_mode')
        category=payload.get('simulation_category','password')
        sql_scenario=payload.get('sql_scenario')
        xss_scenario=payload.get('xss_scenario')
        csrf_scenario=payload.get('csrf_scenario')
        compare=payload.get('compare') is True
        if category in ('sql_injection','xss','csrf'):
            engines={'sql_injection':simulation_sql,'xss':simulation_xss,'csrf':simulation_csrf}
            fields={'sql_injection':'sql_scenario','xss':'xss_scenario','csrf':'csrf_scenario'}
            engine=engines[category]
            scenario_field=fields[category]
            scenario_value=payload.get(scenario_field)
            if scenario_value not in engine.SCENARIOS or defense_mode not in ('with_defense','without_defense') or \
                    speed not in ('slow','normal','fast') or execution_mode not in ('continuous','step_by_step'):
                return jsonify(error='Choose valid simulation settings.'),400
            if compare:
                configs=[{scenario_field:scenario_value,'defense':False,'comparison':True},
                         {scenario_field:scenario_value,'defense':True,'comparison':True}]
            else:
                configs=[{scenario_field:scenario_value,'defense':defense_mode=='with_defense','comparison':False}]
            attack_type=None
        elif category=='password':
            if not isinstance(attack_type,str) or attack_type not in ATTACKS or profile not in ('weak','medium','strong') or \
                target_mode not in ('single','multiple') or defense_mode not in ('with_defense','without_defense') or \
                speed not in ('slow','normal','fast') or max_failed_attempts not in (2,3,4) or \
                execution_mode not in ('continuous','step_by_step'):
                return jsonify(error='Choose valid simulation settings.'),400
            multi_scenario=attack_type in ('password_spraying','credential_stuffing')
            if target_mode != ('multiple' if multi_scenario else 'single'):
                return jsonify(error='This attack type requires the matching demo target selection.'),400
            base={'attack_type':attack_type,'password_profile':profile,'target_mode':target_mode,
                  'defense':False,'speed':speed,'max_failed_attempts':max_failed_attempts,
                  'execution_mode':execution_mode,'comparison':compare}
            configs=[dict(base,defense=False),dict(base,defense=True)] if compare else [dict(base,defense=defense_mode=='with_defense')]
        else:
            return jsonify(error='Choose a supported simulation category.'),400
        runs=[]
        try:
            for config in configs:
                now=datetime.now(timezone.utc).isoformat()
                engine={'sql_injection':simulation_sql,'xss':simulation_xss,'csrf':simulation_csrf}.get(category)
                details=(engine.initial_details(config,now) if engine
                         else initial_details(config,now))
                details['started_epoch']=time.time()
                if execution_mode=='step_by_step':
                    details['status']='paused'
                    details['final_status']='Paused for step-by-step review'
                scenario_name=(engine.SCENARIOS[config[{'sql_injection':'sql_scenario','xss':'xss_scenario','csrf':'csrf_scenario'}[category]]]['name'] if engine
                               else ATTACKS[attack_type]['name'])
                report=Report(user_id=session['uid'],kind='simulation',
                              status='Paused' if execution_mode=='step_by_step' else 'Running',
                              summary=f"{scenario_name} simulation",details=details)
                db.session.add(report); db.session.flush()
                details['simulation_id']=report.id
                report.details=details
                runs.append({'id':report.id,'defense':config['defense'],
                             'label':'With Defense' if config['defense'] else 'Without Defense',
                             'details':details})
            db.session.commit()
        except Exception:
            db.session.rollback()
            app.logger.exception('Advanced simulation setup failed.')
            return jsonify(error='The simulation could not be started. Please try again.'),500
        return jsonify(runs=runs,comparison=compare,
                       interval_ms={'slow':900,'normal':420,'fast':120}[speed])
    @app.post('/simulation/<int:report_id>/step')
    @auth
    @limiter.limit('600 per minute')
    def simulation_advance(report_id):
        report=owned_simulation(report_id)
        details=dict(report.details)
        payload=request.get_json(silent=True)
        step_once=isinstance(payload,dict) and payload.get('step_once') is True
        if details['status']=='running' or (details['status']=='paused' and step_once):
            try:
                elapsed=max(0,(time.time()-details.get('started_epoch',time.time()))*1000)
                engine={'sql_injection':simulation_sql,'xss':simulation_xss,'csrf':simulation_csrf}.get(details.get('scenario_type'))
                (engine.step if engine else simulation_step)(details,elapsed,step_once=step_once)
                if details['status']!='running':
                    details['elapsed_ms']=round(elapsed,1)
                persist_simulation(report,details)
                db.session.commit()
            except Exception:
                db.session.rollback()
                app.logger.exception('Advanced simulation step failed.')
                return jsonify(error='The simulation step could not be saved.'),500
        terminal=report.details['status'] in ('completed','stopped','reset')
        return jsonify(run=report.details,
                       progress=100 if terminal else round(100*report.details['cursor']/max(1,report.details['expected_attempts'])))
    @app.post('/simulation/<int:report_id>/pause')
    @auth
    @limiter.limit('30 per minute')
    def simulation_pause(report_id):
        report=owned_simulation(report_id)
        details=dict(report.details)
        if details['status']=='running':
            details['status']='paused'
            details['final_status']='Paused by user'
            persist_simulation(report,details)
            db.session.commit()
        return jsonify(run=report.details)
    @app.post('/simulation/<int:report_id>/resume')
    @auth
    @limiter.limit('30 per minute')
    def simulation_resume(report_id):
        report=owned_simulation(report_id)
        details=dict(report.details)
        if details['status']=='paused':
            details['status']='running'
            details['final_status']='Simulation running'
            persist_simulation(report,details)
            db.session.commit()
        return jsonify(run=report.details)
    def terminate_simulation(report_id, final_state):
        report=owned_simulation(report_id)
        details=dict(report.details)
        if details['status'] in ('running','paused'):
            try:
                elapsed=max(0,(time.time()-details.get('started_epoch',time.time()))*1000)
                details['elapsed_ms']=round(elapsed,1)
                details['final_status']='Simulation stopped by user' if final_state=='stopped' else 'Simulation reset by user'
                event_type='stopped' if final_state=='stopped' else 'reset'
                description='Simulation stopped' if final_state=='stopped' else 'Simulation reset'
                details['events']=list(details['events'])
                details['events'].append({'elapsed_ms':details['elapsed_ms'],'type':event_type,
                                          'category':'system','description':description,'status':final_state,
                                          'detail':'The local simulation ended at the user’s request.'})
                finish_simulation(details,final_state)
                persist_simulation(report,details)
                db.session.commit()
            except Exception:
                db.session.rollback()
                app.logger.exception('Advanced simulation termination failed.')
                return jsonify(error='The simulation status could not be saved.'),500
        return jsonify(run=report.details)
    @app.post('/simulation/<int:report_id>/stop')
    @auth
    @limiter.limit('30 per minute')
    def simulation_stop(report_id):
        return terminate_simulation(report_id,'stopped')
    @app.post('/simulation/<int:report_id>/reset')
    @auth
    @limiter.limit('30 per minute')
    def simulation_reset(report_id):
        return terminate_simulation(report_id,'reset')
    @app.route('/phishing')
    @auth
    def phishing():
        return render_template('tool.html',tool='phishing',result=None)
    @app.post('/phishing/answer')
    @auth
    def phishing_answer():
        expected={'urgent','domain','http','credential'}
        choices={'urgent','domain','http','credential','branding','greeting'}
        labels={
            'urgent':'Urgent threat and pressure to act',
            'domain':'Unfamiliar or mismatched domain',
            'http':'The page uses an insecure HTTP connection',
            'credential':'Unexpected request for credentials',
            'branding':'The page design looks somewhat familiar',
            'greeting':'The greeting is generic',
        }
        submitted=set(request.form.getlist('sign'))
        selected=submitted & choices
        identified=sorted(selected & expected)
        missed=sorted(expected - selected)
        incorrect=sorted(selected - expected)
        explanations={
            'urgent':'The message threatens suspension today to rush a decision. Pause and verify through a known contact channel.',
            'domain':'The fictional northstar-verify.example.test address is not an official Northstar Bank domain. Check the registrable domain carefully.',
            'http':'HTTP does not encrypt the connection. A lock or HTTPS still cannot prove that a site is legitimate.',
            'credential':'An unexpected link should not be used to submit a password. Open the service from a trusted bookmark instead.',
        }
        result={
            'score':len(identified),'total':len(expected),
            'identified':[labels[key] for key in identified],
            'missed':[labels[key] for key in missed],
            'incorrect':[labels[key] for key in incorrect],
            'explanations':[explanations[key] for key in sorted(expected)],
            'message':f"{len(identified)} of {len(expected)} signs identified",
        }
        save('phishing','Completed','Phishing awareness exercise',result)
        db.session.commit()
        return render_template('tool.html',tool='phishing',result=result)
    @app.route('/email-analyzer',methods=['GET','POST'])
    @limiter.limit('30 per hour')
    @auth
    def email_analyzer():
        fields={key:'' for key in ('sender','reply_to','subject','body','headers')}
        result=None; error=None; report_id=None
        if request.method=='POST':
            fields={key:request.form.get(key,'') for key in fields}
            try:
                fields=normalize_email_fields(**fields)
                result=analyze_email(fields)
            except ValueError as exc:
                error=str(exc)
            if result:
                details={
                    'classification':result['classification'],
                    'risk_score':result['risk_score'],
                    'indicators':result['indicators'],
                    'links':[{'host':link['host'],'risk':link['risk'],'score':link['score'],'findings':link['findings']} for link in result['links']],
                    'analysis_source':result['model_status'],
                    'recommendations':result['recommendations'],
                    'uncertainty':result['uncertainty'],
                }
                if request.form.get('save_email')=='on':
                    details['submitted_email']=fields
                analysis_report=Report(
                    user_id=session['uid'],kind='email_analysis',status=result['classification'],
                    summary=f"Email analysis: {result['classification']} ({result['risk_score']}/100)",details=details,
                )
                db.session.add(analysis_report)
                db.session.commit()
                report_id=analysis_report.id
        return render_template('email_analyzer.html',fields=fields,result=result,error=error,report_id=report_id)
    @app.route('/assistant')
    @auth
    def assistant():
        context_type=request.args.get('context','chat')
        if context_type not in ('chat','email','simulation','report','reports'):
            abort(404)
        ref=request.args.get('ref','')
        if ref and (not ref.isascii() or not ref.isdigit() or len(ref)>12):
            abort(404)
        report=None
        assistant_reports=None
        if context_type in ('email','simulation','report'):
            if not ref:
                abort(404)
            report=Report.query.filter_by(id=int(ref),user_id=session['uid']).first()
            if not report:
                abort(404)
            if context_type=='email' and report.kind!='email_analysis':
                abort(404)
            if context_type=='simulation' and (report.kind!='simulation' or report.status!='Completed' or not isinstance(report.details,dict) or report.details.get('status')!='completed'):
                abort(404)
        elif context_type=='reports':
            assistant_reports=Report.query.filter_by(user_id=session['uid']).order_by(Report.created_at.desc()).limit(100).all()
        return render_template('assistant.html',ai_configured=assistant_configured(app.config),
                               ai_configuration_message=assistant_configuration_error(app.config),
                               context_type=context_type,context_ref=ref,
                               verified_data=build_verified_data(context_type,report=report,reports=assistant_reports))
    @app.post('/api/assistant/chat')
    @auth
    @limiter.limit('12 per minute',key_func=lambda:f"assistant:{session.get('uid')}:{get_remote_address()}")
    def assistant_chat():
        payload=request.get_json(silent=True)
        if not isinstance(payload,dict) or 'user_id' in payload:
            return jsonify(error='Send a valid chat request.',code='invalid_request'),400
        message=payload.get('message')
        if not isinstance(message,str) or not message.strip() or len(message)>2000:
            return jsonify(error='Enter a message of 1–2000 characters.',code='invalid_message'),400
        try:
            history=validate_history(payload.get('history'))
            context_type=payload.get('context','chat')
            context_ref=payload.get('ref')
            selected_report=None
            selected_reports=None
            if context_type in ('email','simulation','report'):
                if not isinstance(context_ref,(str,int)) or not str(context_ref).isascii() or not str(context_ref).isdigit() or len(str(context_ref))>12:
                    raise AssistantError('invalid_context','Choose a valid AuthGuard result.',400)
                selected_report=Report.query.filter_by(id=int(context_ref),user_id=session['uid']).first()
                if selected_report is None:
                    raise AssistantError('context_not_found','That AuthGuard result is not available.',404)
            elif context_type=='reports':
                selected_reports=Report.query.filter_by(user_id=session['uid']).order_by(Report.created_at.desc()).limit(100).all()
            context=build_context(context_type,report=selected_report,reports=selected_reports)
            reply_context=context_for_reply(message,context_type,context)
            reply=generate_reply(message_for_reply(message,reply_context),history,reply_context,app.config)
            reply, reply_suppressed=validate_contextual_reply(reply,context_type,context)
            return jsonify(reply=reply,reply_suppressed=reply_suppressed)
        except AssistantError as exc:
            return jsonify(error=str(exc),code=exc.code),exc.status
    @app.route('/reports')
    @auth
    def reports(): return render_template('reports.html',reports=Report.query.filter_by(user_id=session['uid']).order_by(Report.created_at.desc()).limit(100).all())
    @app.route('/admin')
    @auth
    def admin_page():
        admin(); return render_template('admin.html',recent=Report.query.order_by(Report.created_at.desc()).limit(100).all(),counts={'users':User.query.count(),'reports':Report.query.count(),'events':SecurityEvent.query.count()})
    @app.cli.command('promote-admin')
    def promote_admin():
        """Promote an existing account by email from a trusted local shell."""
        import click
        email=click.prompt('Registered account email').strip().lower(); user=User.query.filter_by(email=email).first()
        if not user: raise click.ClickException('No account with that email exists.')
        user.role='admin'; db.session.commit(); click.echo(f'{user.username} now has educator permissions.')
    @app.errorhandler(403)
    def forbidden(e): return render_template('error.html',code=403,message='Administrator access is required.'),403
    @app.errorhandler(404)
    def missing(e): return render_template('error.html',code=404,message='Page not found.'),404
    @app.errorhandler(429)
    def rate_limited(e):
        if request.path=='/api/assistant/chat':
            return jsonify(error='The assistant is rate limited. Wait a minute and try again.',code='rate_limited'),429
        return render_template('error.html',code=429,message='Too many requests. Please wait and try again.'),429
    @app.errorhandler(413)
    def payload_too_large(e):
        if request.path=='/api/assistant/chat':
            return jsonify(error='The chat request is too large. Shorten the message or clear some conversation history.',code='payload_too_large'),413
        return render_template('error.html',code=413,message='The submitted content is too large.'),413
    return app





