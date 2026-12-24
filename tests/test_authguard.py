import unittest
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from AuthGuard_Submission import create_app, password_strength, analyze_url
from AuthGuard_Submission.email_analyzer import analyze_email, normalize_email_fields
from AuthGuard_Submission.models import db, User, Report, LoginGuard, SecurityEvent

class AuthGuardTests(unittest.TestCase):
    def setUp(self):
        self.session_table=f'server_sessions_{id(self)}'
        self.app=create_app({'TESTING':True,'WTF_CSRF_ENABLED':False,'SQLALCHEMY_DATABASE_URI':'sqlite:///:memory:','SECRET_KEY':'test-secret','SESSION_SQLALCHEMY_TABLE':self.session_table})
        self.ctx=self.app.app_context(); self.ctx.push(); db.create_all(); self.client=self.app.test_client()
    def tearDown(self):
        db.session.remove(); db.drop_all(); self.ctx.pop()
    def register(self,name='learner',email='learner@example.test',password='LongUnique!River2026'):
        return self.client.post('/register',data={'username':name,'email':email,'password':password},follow_redirects=True)
    def test_registration_login_logout_and_protection(self):
        self.assertEqual(self.client.get('/dashboard').status_code,302)
        self.register(); self.assertEqual(User.query.count(),1)
        user=User.query.first(); self.assertNotEqual(user.password_hash,'LongUnique!River2026')
        self.assertIn(b'username',self.register().data)
        self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        self.assertEqual(self.client.get('/dashboard').status_code,200)
        self.assertEqual(self.client.get('/login').status_code,302)
        self.client.post('/logout'); self.assertEqual(self.client.get('/dashboard').status_code,302)
    def test_session_cookie_contains_only_server_session_identifier(self):
        self.register()
        with self.client.session_transaction() as before: before['preauth']='marker'
        old_cookie=self.client.get_cookie('authguard_session')
        self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        cookie=self.client.get_cookie('authguard_session')
        self.assertIsNotNone(cookie); self.assertNotIn('learner',cookie.value); self.assertNotEqual(old_cookie.value,cookie.value)
        self.assertEqual(db.session.execute(db.text(f'SELECT COUNT(*) FROM {self.session_table}')).scalar_one(),1)
        self.client.post('/logout')
        self.assertEqual(db.session.execute(db.text(f'SELECT COUNT(*) FROM {self.session_table}')).scalar_one(),0)
    def test_duplicate_username_and_email_and_backend_password_policy(self):
        self.register()
        self.register(name='other',email='learner@example.test')
        self.assertEqual(User.query.count(),1)
        self.register(name='learner',email='other@example.test')
        self.assertEqual(User.query.count(),1)
        self.register(name='third',email='third@example.test',password='password123')
        self.assertEqual(User.query.count(),1)
    def test_password_policy(self):
        self.assertEqual(password_strength('password123')['level'],'Weak')
        self.assertEqual(password_strength('LongUnique!River2026')['level'],'Strong')
    def test_url_assessment_is_explainable(self):
        self.assertEqual(analyze_url('http://192.0.2.1/login')['risk'],'Suspicious')
        self.assertEqual(analyze_url('https://example.org')['risk'],'Likely Safe')
        self.assertEqual(analyze_url('ftp://bad.test')['risk'],'High Risk')
        self.assertEqual(analyze_url('http://user@192.0.2.1/verify')['risk'],'High Risk')
        self.assertIn('encoded', ' '.join(analyze_url('https://xn--bcher-kva.example/%2F')['findings']).lower())
        self.assertEqual(analyze_url('https://example.org:bad')['risk'],'High Risk')
        self.assertEqual(analyze_url('')['risk'],'High Risk')
        self.assertEqual(analyze_url('https://example.org/'+('a'*130))['risk'],'Suspicious')
    def test_simulation_and_report_are_saved(self):
        self.register(); self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        response=self.client.post('/simulation',data={'scenario':'weak'})
        self.assertEqual(response.status_code,200)
        row=Report.query.filter_by(kind='simulation').one()
        self.assertEqual(row.details['attempts'],3); self.assertTrue(row.details['cracked']); self.assertGreaterEqual(row.details['elapsed_ms'],0)
        self.client.post('/simulation',data={'scenario':'strong'})
        strong=Report.query.filter_by(kind='simulation').order_by(Report.id.desc()).first()
        self.assertEqual(strong.details['attempts'],5); self.assertFalse(strong.details['cracked'])
    def test_admin_route_is_protected(self):
        self.register(); self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        self.assertEqual(self.client.get('/admin').status_code,403)
    def test_local_admin_promotion_command_grants_role(self):
        self.register()
        runner=self.app.test_cli_runner(); result=runner.invoke(args=['promote-admin'],input='learner@example.test\n')
        self.assertEqual(result.exit_code,0,result.output)
        self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        self.assertEqual(self.client.get('/admin').status_code,200)
    def test_failed_login_persists_temporary_lockout(self):
        self.register()
        for _ in range(5):
            self.client.post('/login',data={'username':'learner','password':'incorrect'})
        self.assertEqual(LoginGuard.query.count(),1)
        guard=LoginGuard.query.one(); self.assertEqual(guard.failures,5); self.assertGreater(guard.locked_until,guard.window_started)
        response=self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        self.assertIn(b'Temporarily restricted',response.data)
        self.assertEqual(SecurityEvent.query.filter_by(event_type='login_restricted').count(),1)
    def test_phishing_task_collects_no_credentials_and_saves_feedback(self):
        self.register(); self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        page=self.client.get('/phishing')
        self.assertEqual(page.status_code,200); self.assertNotIn(b'name="password"',page.data)
        response=self.client.post('/phishing/answer',data={'sign':['urgent','domain']})
        self.assertIn(b'2 of 4 signs identified',response.data)
        self.assertEqual(Report.query.filter_by(kind='phishing').count(),1)
    def test_url_report_is_scoped_to_owner_and_dashboard_uses_records(self):
        self.register(); self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        self.client.post('/url',data={'url':'http://192.0.2.1/login'})
        self.assertEqual(Report.query.filter_by(user_id=User.query.filter_by(username='learner').one().id,kind='url').count(),1)
        dashboard=self.client.get('/dashboard')
        self.assertIn(b'URL CHECKS',dashboard.data); self.assertIn(b'Last successful login',dashboard.data)
        uid=User.query.filter_by(username='learner').one().id
        other=User(username='other',email='other@example.test',password_hash='unused'); db.session.add(other); db.session.commit()
        with self.client.session_transaction() as sess: sess['uid']=other.id; sess['name']='other'; sess['role']='user'
        reports=self.client.get('/reports')
        self.assertNotIn(b'URL risk assessment',reports.data)
    def test_rate_limiter_returns_429_for_excessive_login_posts(self):
        for _ in range(11): self.client.post('/login',data={'username':'missing','password':'x'})
        self.assertEqual(self.client.post('/login',data={'username':'missing','password':'x'}).status_code,429)
    def test_csrf_and_security_headers_are_enabled(self):
        secured=create_app({'TESTING':True,'SQLALCHEMY_DATABASE_URI':'sqlite:///:memory:','SECRET_KEY':'csrf-test','SESSION_SQLALCHEMY_TABLE':f'server_sessions_csrf_{id(self)}'})
        with secured.app_context(): db.create_all()
        client=secured.test_client(); response=client.post('/login',data={'username':'x','password':'x'})
        self.assertEqual(response.status_code,400)
        headers=client.get('/login').headers
        self.assertEqual(headers['X-Frame-Options'],'DENY'); self.assertEqual(headers['X-Content-Type-Options'],'nosniff')

    def test_password_score_is_consistent_and_bounded(self):
        strong=password_strength('River!Silver#2026')
        self.assertEqual(strong['score'],6)
        self.assertEqual(strong['max_score'],6)
        self.assertEqual(strong['level'],'Strong')
        self.assertEqual(password_strength('password123')['level'],'Weak')
        self.assertNotEqual(password_strength('Paaaaaa!2026')['level'],'Strong')
        self.assertNotEqual(password_strength('RiverABCD!2026')['level'],'Strong')

    def test_password_checker_never_saves_plaintext(self):
        self.register(); self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        secret='River!Silver#2026'
        self.client.post('/password',data={'password':secret})
        report=Report.query.filter_by(kind='password').one()
        self.assertNotIn(secret,str(report.details))
        self.assertEqual(report.details.get('level'),'Strong')

    def test_simulation_rejects_unlisted_scenario(self):
        self.register(); self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        response=self.client.post('/simulation',data={'scenario':'custom-password'})
        self.assertEqual(response.status_code,400)
        self.assertEqual(Report.query.filter_by(kind='simulation').count(),0)

    def test_phishing_feedback_lists_identified_missed_and_incorrect(self):
        self.register(); self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        response=self.client.post('/phishing/answer',data={'sign':['urgent','branding','<script>']})
        self.assertIn(b'1 of 4 signs identified',response.data)
        self.assertIn(b'Unfamiliar or mismatched domain',response.data)
        self.assertIn(b'not reliable warning signs',response.data)
        self.assertNotIn(b'<script>',response.data)
        saved=Report.query.filter_by(kind='phishing').one()
        self.assertEqual(len(saved.details['missed']),3)
        self.assertEqual(saved.details['incorrect'],['The page design looks somewhat familiar'])

    def test_url_checker_handles_schemes_unicode_and_encoded_characters(self):
        self.assertEqual(analyze_url('javascript:alert(1)')['risk'],'High Risk')
        encoded=analyze_url('https://example.org/%00%5c')
        self.assertTrue(any('Encoded control' in item for item in encoded['findings']))
        unicode=analyze_url('https://раypal.example')
        self.assertTrue(any('international characters' in item.lower() for item in unicode['findings']))
        overlong=analyze_url('https://example.org/'+('a'*130))
        self.assertEqual(overlong['risk'],'Suspicious')
        self.assertEqual(overlong['score'],30)
    def test_frontend_and_backend_password_rules_share_the_same_scale(self):
        from pathlib import Path
        source=Path(self.app.static_folder,'app.js').read_text(encoding='utf-8-sig')
        self.assertIn('Math.min(6, score)',source)
        self.assertIn('passwordLength >= 12',source)
        self.assertIn('score === 6',source)
        self.assertIn("['password', 'qwerty', 'admin123', 'letmein', 'welcome']",source)
        self.assertEqual(password_strength('River!Silver#2026')['max_score'],6)
    def test_dashboard_and_dedicated_url_checker_use_real_records(self):
        self.register(); self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        dashboard=self.client.get('/dashboard')
        self.assertIn(b'Activity Feed',dashboard.data)
        self.assertIn(b'Quick Setup',dashboard.data)
        self.assertIn(b'href="/email-analyzer"',dashboard.data)
        self.assertIn(b'Email Analyzer',dashboard.data)
        self.assertIn(b'Security activity timeline',dashboard.data)
        self.assertIn(b'>Refresh</button>',dashboard.data)
        self.assertNotIn(b'Check a URL',dashboard.data)
        self.assertNotIn(b'Check URL</button>',dashboard.data)
        response=self.client.post('/url',data={'url':'http://192.0.2.1/login'})
        self.assertEqual(response.status_code,200)
        self.assertIn(b'Analyze URL',response.data)
        self.assertIn(b'Suspicious',response.data)
        self.assertIn(b'TRADITIONAL HEURISTIC ANALYSIS',response.data)
        self.assertIn(b'AI-POWERED URL THREAT DETECTION',response.data)
        self.assertIn(b'ANALYSIS COMPARISON',response.data)
        self.assertEqual(Report.query.filter_by(kind='url').count(),1)
    def test_password_eye_toggle_covers_all_password_forms(self):
        script=Path(self.app.static_folder,'app.js').read_text(encoding='utf-8-sig')
        templates=Path(self.app.root_path,'templates')
        base=(templates/'base.html').read_text(encoding='utf-8-sig')
        auth=(templates/'auth.html').read_text(encoding='utf-8-sig')
        tool=(templates/'tool.html').read_text(encoding='utf-8-sig')
        self.assertIn("querySelectorAll('input[type=\"password\"]')",script)
        self.assertIn("field.type = visible ? 'text' : 'password'",script)
        self.assertIn('aria-pressed',script)
        self.assertIn('app.js',base)
        self.assertIn('type=\"password\"',auth)
        self.assertIn('type=\"password\"',tool)
    def test_email_analyzer_indicators_url_reuse_and_input_validation(self):
        clean=analyze_email(normalize_email_fields(sender='colleague@example.org',subject='Meeting notes',body='Attached are the meeting notes from yesterday.'))
        self.assertEqual(clean['classification'],'Likely Legitimate')
        self.assertIsNone(clean['model_confidence'])
        self.assertTrue(clean['uncertainty'])
        phishing=analyze_email(normalize_email_fields(
            body='From: PayPal Support <attacker@evil.test>\r\nReply-To: help@redirect.test\r\nSubject: Urgent account action\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nVerify your account immediately and send your password. Visit http://192.0.2.1/login'
        ))
        self.assertEqual(phishing['classification'],'Phishing')
        codes={item['code'] for item in phishing['indicators']}
        self.assertTrue({'reply_mismatch','brand_mismatch','urgency','sensitive_request','url_risk'}.issubset(codes))
        self.assertEqual(phishing['links'][0]['risk'],'Suspicious')
        html=analyze_email(normalize_email_fields(
            subject='Review this document',body='<a href="https://evil.example/path">https://paypal.com</a>',
            headers='Authentication-Results: mx.example; spf=fail; dkim=pass; dmarc=fail',
        ))
        html_codes={item['code'] for item in html['indicators']}
        self.assertTrue({'link_text_mismatch','supplied_auth_failure'}.issubset(html_codes))
        mime=normalize_email_fields(body=(
            'From: sender@example.test\r\nSubject: Report\r\nMIME-Version: 1.0\r\n'
            'Content-Type: multipart/mixed; boundary="abc"\r\n\r\n--abc\r\n'
            'Content-Type: text/plain\r\n\r\nPlease review.\r\n--abc\r\n'
            'Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="report.docm"\r\n\r\n'
            'not executed\r\n--abc--\r\n'
        ))
        self.assertEqual(mime['attachment_names'],['report.docm'])
        self.assertIn('attachment',{item['code'] for item in analyze_email(mime)['indicators']})
        with self.assertRaises(ValueError): normalize_email_fields()
        with self.assertRaises(ValueError): normalize_email_fields(sender='bad-address',body='Hello')
    def test_email_analyzer_route_privacy_and_report_isolation(self):
        self.assertEqual(self.client.get('/email-analyzer').status_code,302)
        self.register(); self.client.post('/login',data={'username':'learner','password':'LongUnique!River2026'})
        page=self.client.get('/email-analyzer')
        self.assertEqual(page.status_code,200)
        self.assertIn(b'Email analyzer',page.data)
        self.assertIn(b'Sender email address',page.data)
        self.assertIn(b'Optional email headers',page.data)
        invalid=self.client.post('/email-analyzer',data={'sender':'bad-address','body':'Test'})
        self.assertEqual(invalid.status_code,200)
        self.assertIn(b'Sender must contain a valid email address',invalid.data)
        self.assertEqual(Report.query.filter_by(kind='email_analysis').count(),0)
        response=self.client.post('/email-analyzer',data={
            'sender':'sender@example.org','subject':'Hello','body':'A routine meeting update.',
        })
        self.assertEqual(response.status_code,200)
        self.assertIn(b'Likely Legitimate',response.data)
        row=Report.query.filter_by(kind='email_analysis').one()
        self.assertNotIn('submitted_email',row.details)
        self.assertEqual(row.user_id,User.query.filter_by(username='learner').one().id)
        self.client.post('/email-analyzer',data={
            'sender':'attacker@evil.test','subject':'Urgent','body':'<script>alert(1)</script>','save_email':'on',
        })
        saved=Report.query.filter_by(kind='email_analysis').order_by(Report.id.desc()).first()
        self.assertEqual(saved.details['submitted_email']['body'],'<script>alert(1)</script>')
        reports_page=self.client.get('/reports')
        self.assertIn(b'Email analysis',reports_page.data)
        self.assertNotIn(b'<script>alert(1)</script>',reports_page.data)
        self.assertIn(b'&lt;script&gt;alert(1)&lt;/script&gt;',reports_page.data)
        self.client.post('/logout')
        self.register(name='second',email='second@example.test')
        self.client.post('/login',data={'username':'second','password':'LongUnique!River2026'})
        self.assertNotIn(b'Email analysis',self.client.get('/reports').data)
if __name__=='__main__': unittest.main()







