import hashlib
import sys
import time
import unittest
import bcrypt
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from AuthGuard_Submission import create_app
from AuthGuard_Submission.models import db, User, PasswordResetToken
from AuthGuard_Submission.password_reset import send_password_reset_email, valid_reset_base_url


class PasswordResetTests(unittest.TestCase):
    def setUp(self):
        self.session_table=f'reset_sessions_{id(self)}'
        self.app=create_app({
            'TESTING':True,'WTF_CSRF_ENABLED':False,
            'SQLALCHEMY_DATABASE_URI':'sqlite:///:memory:',
            'SECRET_KEY':'password-reset-tests',
            'SESSION_SQLALCHEMY_TABLE':self.session_table,
            'SMTP_HOST':'','SMTP_PORT':587,'SMTP_USERNAME':'','SMTP_PASSWORD':'',
            'SMTP_USE_TLS':True,'MAIL_DEFAULT_SENDER':'','RESET_BASE_URL':'https://authguard.example',
            'APP_ENV':'testing','PASSWORD_RESET_TOKEN_TTL_SECONDS':1800,
        })
        self.context=self.app.app_context(); self.context.push()
        db.create_all(); self.client=self.app.test_client()

    def tearDown(self):
        db.session.remove(); db.drop_all(); self.context.pop()

    def register(self):
        return self.client.post('/register',data={
            'username':'learner','email':'learner@example.test',
            'password':'LongUnique!River2026',
        },follow_redirects=True)

    def enable_mail(self):
        self.app.config.update({
            'SMTP_HOST':'smtp.example.test','SMTP_PORT':587,
            'SMTP_USERNAME':'test-user','SMTP_PASSWORD':'test-password',
            'SMTP_USE_TLS':True,'MAIL_DEFAULT_SENDER':'AuthGuard <noreply@example.test>',
            'RESET_BASE_URL':'https://authguard.example',
        })

    def request_link(self):
        with patch('AuthGuard_Submission.send_password_reset_email') as send_mail:
            response=self.client.post('/forgot-password',data={'email':'learner@example.test'},follow_redirects=True)
        self.assertEqual(response.status_code,200)
        self.assertIn(b'If an account with that email address exists',response.data)
        self.assertEqual(send_mail.call_count,1)
        return send_mail.call_args.args[2]

    def test_login_link_and_unknown_email_response_are_generic(self):
        self.register(); self.enable_mail()
        login=self.client.get('/login')
        self.assertIn(b'Forgot Password?',login.data)
        self.assertIn(b'href="/forgot-password"',login.data)
        with patch('AuthGuard_Submission.send_password_reset_email') as send_mail:
            existing=self.client.post('/forgot-password',data={'email':'learner@example.test'},follow_redirects=True,headers={'Host':'attacker.example'})
            unknown=self.client.post('/forgot-password',data={'email':'missing@example.test'},follow_redirects=True)
        self.assertEqual(send_mail.call_count,1)
        self.assertEqual(send_mail.call_args.args[0]['RESET_BASE_URL'],'https://authguard.example')
        message=b'If an account with that email address exists, a reset link will be sent.'
        self.assertIn(message,existing.data); self.assertIn(message,unknown.data)
        self.assertEqual(PasswordResetToken.query.count(),1)

    def test_tokens_are_hashed_expiring_single_use_and_change_password(self):
        self.register(); self.enable_mail()
        token=self.request_link()
        row=PasswordResetToken.query.one()
        self.assertNotEqual(row.token_hash,token)
        self.assertEqual(row.token_hash,hashlib.sha256(token.encode()).hexdigest())
        self.assertGreater(row.expires_at,int(time.time()))
        self.assertLessEqual(row.expires_at-int(time.time()),1800)
        page=self.client.get('/reset-password#'+token)
        self.assertEqual(page.status_code,200)
        self.assertIn(b'data-reset-form',page.data)
        self.assertIn(b'hidden',page.data)
        self.assertEqual(page.headers['Cache-Control'],'no-store')
        self.assertEqual(page.headers['Referrer-Policy'],'no-referrer')

        response=self.client.post('/reset-password',data={
            'token':token,'password':'Quartz!Meadow#7824',
            'confirmation':'Quartz!Meadow#7824',
        })
        self.assertEqual(response.status_code,302)
        self.assertEqual(row.used_at is not None,True)
        self.assertNotIn(token.encode(),response.data)
        user=User.query.filter_by(email='learner@example.test').one()
        self.assertTrue(bcrypt.checkpw(b'Quartz!Meadow#7824',user.password_hash.encode()))

        reused=self.client.post('/reset-password',data={
            'token':token,'password':'AnotherStrong!Password2026',
            'confirmation':'AnotherStrong!Password2026',
        })
        self.assertEqual(reused.status_code,400)
        self.assertIn(b'invalid or expired',reused.data)
        bad_login=self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        self.assertIn(b'Sign-in failed',bad_login.data)
        good_login=self.client.post('/login',data={'username':'learner','password':'Quartz!Meadow#7824'})
        self.assertEqual(good_login.status_code,302)

    def test_invalid_email_expiry_new_request_revocation_and_mismatch(self):
        self.register(); self.enable_mail()
        invalid=self.client.post('/forgot-password',data={'email':'not-an-email'})
        self.assertEqual(invalid.status_code,400)
        self.assertIn(b'Enter a valid email address',invalid.data)
        first=self.request_link()
        old=PasswordResetToken.query.one()
        second=self.request_link()
        self.assertNotEqual(first,second)
        self.assertIsNotNone(old.revoked_at)
        current=PasswordResetToken.query.filter_by(token_hash=hashlib.sha256(second.encode()).hexdigest()).one()
        mismatch=self.client.post('/reset-password',data={
            'token':second,'password':'Quartz!Meadow#7824','confirmation':'DifferentStrong!2026',
        })
        self.assertEqual(mismatch.status_code,400)
        self.assertIn(b'do not match',mismatch.data)
        self.assertIsNone(current.used_at)
        current.expires_at=int(time.time())-1; db.session.commit()
        expired=self.client.post('/reset-password',data={
            'token':second,'password':'Quartz!Meadow#7824','confirmation':'Quartz!Meadow#7824',
        })
        self.assertEqual(expired.status_code,400)
        self.assertIsNone(current.used_at)

    def test_no_smtp_uses_generic_response_without_creating_token(self):
        self.register()
        for address in ('learner@example.test','missing@example.test'):
            response=self.client.post('/forgot-password',data={'email':address},follow_redirects=True)
            self.assertIn(b'If an account with that email address exists',response.data)
            self.assertIn(b'Email delivery is not configured',response.data)
        self.assertEqual(PasswordResetToken.query.count(),0)

    def test_smtp_failure_is_generic_and_does_not_commit_token(self):
        self.register(); self.enable_mail()
        self.request_link()
        previous=PasswordResetToken.query.one()
        tokens=[]
        def fail_delivery(_config,_recipient,token,**_kwargs):
            tokens.append(token)
            raise OSError('mail service unavailable')
        with patch('AuthGuard_Submission.send_password_reset_email',side_effect=fail_delivery):
            with self.assertLogs('AuthGuard_Submission',level='ERROR') as captured:
                existing=self.client.post('/forgot-password',data={'email':'learner@example.test'},follow_redirects=True)
            unknown=self.client.post('/forgot-password',data={'email':'missing@example.test'},follow_redirects=True)
        generic=b'If an account with that email address exists, a reset link will be sent.'
        self.assertIn(generic,existing.data); self.assertIn(generic,unknown.data)
        self.assertEqual(PasswordResetToken.query.count(),1)
        self.assertIsNone(previous.revoked_at)
        self.assertTrue(tokens)
        self.assertNotIn(tokens[0], '\n'.join(captured.output))

    def test_reset_request_rate_limit(self):
        for index in range(5):
            response=self.client.post('/forgot-password',data={'email':f'user{index}@example.test'})
            self.assertEqual(response.status_code,302)
        limited=self.client.post('/forgot-password',data={'email':'another@example.test'})
        self.assertEqual(limited.status_code,429)

    def test_reset_mail_uses_trusted_base_and_fragment_token(self):
        config={
            'APP_ENV':'production','SMTP_HOST':'smtp.example.test','SMTP_PORT':587,
            'SMTP_USERNAME':'user','SMTP_PASSWORD':'secret','SMTP_USE_TLS':True,
            'MAIL_DEFAULT_SENDER':'AuthGuard <noreply@example.test>',
            'RESET_BASE_URL':'https://authguard.example',
        }
        self.assertTrue(valid_reset_base_url(config['RESET_BASE_URL'],production=True))
        self.assertFalse(valid_reset_base_url('http://attacker.example',production=True))
        self.assertFalse(valid_reset_base_url('https://user@host.example',production=True))
        token='T'*43
        with patch('AuthGuard_Submission.password_reset.smtplib.SMTP') as smtp_factory:
            send_password_reset_email(config,'learner@example.test',token)
        smtp=smtp_factory.return_value.__enter__.return_value
        smtp.starttls.assert_called_once()
        sent=smtp.send_message.call_args.args[0]
        self.assertIn('https://authguard.example/reset-password#'+token,sent.get_content())
        self.assertEqual(sent['To'],'learner@example.test')
        self.assertNotIn('secret',sent.get_content())


if __name__=='__main__':
    unittest.main()
