import hashlib
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from AuthGuard_Submission import create_app
from AuthGuard_Submission.models import db, User, Report, SecurityEvent, RecoveryEmailVerification


class AccountSettingsTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app({
            'TESTING': True, 'WTF_CSRF_ENABLED': False,
            'SQLALCHEMY_DATABASE_URI': 'sqlite:///:memory:',
            'SECRET_KEY': 'account-settings-test',
            'SESSION_SQLALCHEMY_TABLE': f'account_settings_{id(self)}',
            'SMTP_HOST': '', 'SMTP_PORT': 587, 'SMTP_USERNAME': '', 'SMTP_PASSWORD': '',
            'SMTP_USE_TLS': True, 'MAIL_DEFAULT_SENDER': '',
            'RESET_BASE_URL': 'https://authguard.example', 'APP_ENV': 'testing',
        })
        self.ctx = self.app.app_context(); self.ctx.push()
        db.create_all(); self.client = self.app.test_client()
        self.client.post('/register', data={
            'username': 'learner', 'email': 'learner@example.test',
            'password': 'LongUnique!River2026',
        })
        self.client.post('/login', data={'username': 'learner', 'password': 'LongUnique!River2026'})

    def tearDown(self):
        db.session.remove(); db.drop_all(); self.ctx.pop()

    def test_settings_page_and_profile_update_are_owner_scoped(self):
        page = self.client.get('/account-settings')
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'Account Settings', page.data)
        self.assertIn(b'No external accounts are linked', page.data)
        response = self.client.post('/account-settings/profile', data={
            'username': 'updated_user', 'email': 'updated@example.test',
        })
        user = User.query.one()
        self.assertEqual(response.status_code, 302)
        self.assertEqual((user.username, user.email), ('updated_user', 'updated@example.test'))

    def test_recovery_email_is_pending_then_verified_and_token_is_hashed(self):
        self.app.config.update({
            'SMTP_HOST': 'smtp.example.test', 'SMTP_PORT': 587,
            'SMTP_USERNAME': 'mailer', 'SMTP_PASSWORD': 'test-secret',
            'MAIL_DEFAULT_SENDER': 'AuthGuard <noreply@example.test>',
        })
        with patch('AuthGuard_Submission.send_recovery_verification_email') as send_mail:
            response = self.client.post('/account-settings/recovery-email', data={
                'recovery_email': 'recovery@example.test',
            })
        self.assertEqual(response.status_code, 302)
        send_mail.assert_called_once()
        token = send_mail.call_args.args[2]
        row = RecoveryEmailVerification.query.one()
        self.assertEqual(row.token_hash, hashlib.sha256(token.encode()).hexdigest())
        self.assertNotEqual(row.token_hash, token)
        page = self.client.get('/verify-recovery-email#' + token)
        self.assertEqual(page.status_code, 200)
        verified = self.client.post('/verify-recovery-email', data={'token': token})
        user = User.query.one()
        self.assertEqual(verified.status_code, 302)
        self.assertEqual(user.recovery_email, 'recovery@example.test')
        self.assertTrue(user.recovery_email_verified)
        self.assertIsNotNone(row.used_at)
        again = self.client.post('/verify-recovery-email', data={'token': token})
        self.assertEqual(again.status_code, 400)

    def test_recovery_email_fails_safely_when_smtp_is_unconfigured(self):
        response = self.client.post('/account-settings/recovery-email', data={
            'recovery_email': 'recovery@example.test',
        }, follow_redirects=True)
        self.assertIn(b'unavailable until the site administrator configures SMTP', response.data)
        self.assertEqual(RecoveryEmailVerification.query.count(), 0)

    def test_password_change_checks_current_password_and_revokes_reset_links(self):
        from AuthGuard_Submission.models import PasswordResetToken
        db.session.add(PasswordResetToken(user_id=User.query.one().id, token_hash='a' * 64,
                                          created_at=int(time.time()), expires_at=int(time.time()) + 600))
        db.session.commit()
        failed = self.client.post('/account-settings/password', data={
            'current_password': 'wrong', 'new_password': 'NewStrong!Pass2027',
            'confirmation': 'NewStrong!Pass2027',
        }, follow_redirects=True)
        self.assertIn(b'Current password is incorrect', failed.data)
        ok = self.client.post('/account-settings/password', data={
            'current_password': 'LongUnique!River2026', 'new_password': 'NewStrong!Pass2027',
            'confirmation': 'NewStrong!Pass2027',
        }, follow_redirects=True)
        self.assertIn(b'Password changed successfully', ok.data)
        self.client.post('/logout')
        self.assertEqual(self.client.post('/login', data={
            'username': 'learner', 'password': 'NewStrong!Pass2027',
        }).status_code, 302)
        self.assertIsNotNone(PasswordResetToken.query.one().revoked_at)

    def test_account_deletion_requires_confirmation_and_password_and_removes_records(self):
        user = User.query.one()
        db.session.add(Report(user_id=user.id, kind='url', status='safe', summary='test', details={}))
        db.session.add(SecurityEvent(user_id=user.id, event_type='test', detail='test'))
        db.session.commit()
        rejected = self.client.post('/account-settings/delete', data={
            'confirm_delete': 'yes', 'current_password': 'wrong',
        }, follow_redirects=True)
        self.assertIn(b'Current password is incorrect', rejected.data)
        self.assertEqual(User.query.count(), 1)
        deleted = self.client.post('/account-settings/delete', data={
            'confirm_delete': 'yes', 'current_password': 'LongUnique!River2026',
        })
        self.assertEqual(deleted.status_code, 302)
        self.assertEqual(User.query.count(), 0)
        self.assertEqual(Report.query.count(), 0)
        self.assertEqual(SecurityEvent.query.count(), 0)
        self.assertEqual(self.client.get('/account-settings').status_code, 302)


if __name__ == '__main__':
    unittest.main()
