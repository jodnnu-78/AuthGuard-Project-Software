import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from AuthGuard_Submission import create_app
from AuthGuard_Submission.models import db, User, Report, SecurityEvent, LoginGuard


class AdvancedSimulationTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app({
            'TESTING': True, 'WTF_CSRF_ENABLED': False,
            'SQLALCHEMY_DATABASE_URI': 'sqlite:///:memory:',
            'SECRET_KEY': 'advanced-simulation-tests',
            'SESSION_SQLALCHEMY_TABLE': f'advanced_sim_{id(self)}',
        })
        self.ctx = self.app.app_context(); self.ctx.push()
        db.create_all(); self.client = self.app.test_client()
        self.client.post('/register', data={
            'username': 'simulator', 'email': 'simulator@example.test',
            'password': 'LongUnique!River2026',
        })
        self.client.post('/login', data={
            'username': 'simulator', 'password': 'LongUnique!River2026',
        })

    def tearDown(self):
        db.session.remove(); db.drop_all(); self.ctx.pop()

    def start(self, attack, targets, **values):
        payload = {
            'attack_type': attack, 'target_mode': targets,
            'password_profile': 'weak', 'defense_mode': 'with_defense',
            'speed': 'fast', 'max_failed_attempts': 2,'execution_mode':'continuous',
        }
        payload.update(values)
        response = self.client.post('/simulation/start', json=payload)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        return response.json

    def run_to_end(self, run_id):
        for _ in range(15):
            response = self.client.post(f'/simulation/{run_id}/step')
            self.assertEqual(response.status_code, 200)
            run = response.json['run']
            if run['status'] != 'running':
                return run
        self.fail('The bounded simulation did not finish within its attempt limit.')

    def test_all_synthetic_attack_types_are_identified_and_defended(self):
        scenarios = [
            ('brute_force', 'single', 'Brute Force'),
            ('dictionary_attack', 'single', 'Dictionary Attack'),
            ('password_spraying', 'multiple', 'Password Spraying'),
            ('credential_stuffing', 'multiple', 'Credential Stuffing'),
        ]
        initial_hash = User.query.one().password_hash
        initial_login_events = SecurityEvent.query.filter_by(event_type='login_failed').count()
        initial_guards = LoginGuard.query.count()
        for attack, targets, expected in scenarios:
            baseline_id = self.start(attack, targets, defense_mode='without_defense')['runs'][0]['id']
            baseline = self.run_to_end(baseline_id)
            self.assertEqual(baseline['classification']['name'], expected)
            self.assertEqual(baseline['blocked_attempts'], 0)
            self.assertEqual(baseline['lockout_events'], 0)

            defended_id = self.start(attack, targets)['runs'][0]['id']
            defended = self.run_to_end(defended_id)
            self.assertEqual(defended['classification']['name'], expected)
            self.assertGreater(defended['attempts'], 0)
            self.assertEqual(defended['attempts'], defended['failed_attempts'] + defended['successful_attempts'] + defended['blocked_attempts'])
            self.assertGreater(defended['rate_limit_events'], 0)
            self.assertGreater(defended['lockout_events'], 0)
            self.assertTrue(any(event['type'] == 'blocked' for event in defended['events']))
            self.assertEqual(defended['status'], 'completed')
            self.assertTrue(all('candidate' not in event or isinstance(event.get('candidate_index'), int)
                                for event in defended['events']))
        self.assertEqual(User.query.one().password_hash, initial_hash)
        self.assertEqual(SecurityEvent.query.filter_by(event_type='login_failed').count(), initial_login_events)
        self.assertEqual(LoginGuard.query.count(), initial_guards)
        self.assertEqual(Report.query.filter_by(kind='simulation').count(), 8)
        for report in Report.query.filter_by(kind='simulation').all():
            self.assertNotIn('LongUnique!River2026', str(report.details))
        dictionary = next(report for report in Report.query.filter_by(kind='simulation').all()
                          if report.details['config']['attack_type']=='dictionary_attack')
        self.assertTrue(any('demo2024' in event['detail'] for event in dictionary.details['events']))
        stuffing = next(report for report in Report.query.filter_by(kind='simulation').all()
                        if report.details['config']['attack_type']=='credential_stuffing')
        self.assertEqual(stuffing.details['synthetic_pair_count'],12)
        self.assertIn(b'Advanced Brute Force simulation', self.client.get('/reports').data)

    def test_automatic_unlock_and_event_timeline_are_recorded(self):
        run_id = self.start('brute_force', 'single')['runs'][0]['id']
        run = self.run_to_end(run_id)
        event_types = [event['type'] for event in run['events']]
        self.assertIn('rate_limited', event_types)
        self.assertIn('locked', event_types)
        self.assertIn('blocked', event_types)
        self.assertIn('unlocked', event_types)
        self.assertTrue(any(event['category']=='attack' and event['status']=='failed' for event in run['events']))
        self.assertTrue(any(event['category']=='defense' and event['status']=='blocked' for event in run['events']))
        self.assertEqual(event_types[0], 'started')
        times = [event['elapsed_ms'] for event in run['events']]
        self.assertEqual(times, sorted(times))

    def test_failure_threshold_is_configurable(self):
        run_id = self.start('brute_force', 'single', max_failed_attempts=3)['runs'][0]['id']
        run = self.run_to_end(run_id)
        rate_limit_index = next(i for i, event in enumerate(run['events']) if event['type'] == 'rate_limited')
        failures_before_lock = sum(event['type'] == 'attempt' and event['status'] == 'failed'
                                   for event in run['events'][:rate_limit_index])
        self.assertEqual(failures_before_lock, 3)
        self.assertEqual(run['maximum_failed_attempts'], 3)

    def test_comparison_uses_identical_inputs_and_records_observed_differences(self):
        data = self.start('brute_force', 'single', compare=True)
        self.assertTrue(data['comparison'])
        self.assertEqual(len(data['runs']), 2)
        results = [self.run_to_end(run['id']) for run in data['runs']]
        without, with_defense = sorted(results, key=lambda result: result['config']['defense'])
        baseline_config = dict(without['config']); defense_config = dict(with_defense['config'])
        baseline_config.pop('defense'); defense_config.pop('defense')
        self.assertEqual(baseline_config, defense_config)
        self.assertGreater(with_defense['blocked_attempts'], 0)
        self.assertGreater(with_defense['lockout_events'], 0)
        self.assertEqual(without['classification']['name'], with_defense['classification']['name'])

    def test_stop_reset_and_user_scoping(self):
        first = self.start('password_spraying', 'multiple')['runs'][0]['id']
        self.client.post(f'/simulation/{first}/step')
        stopped = self.client.post(f'/simulation/{first}/stop')
        self.assertEqual(stopped.json['run']['status'], 'stopped')
        again = self.client.post(f'/simulation/{first}/step')
        self.assertEqual(again.json['run']['status'], 'stopped')

        second = self.start('credential_stuffing', 'multiple')['runs'][0]['id']
        reset = self.client.post(f'/simulation/{second}/reset')
        self.assertEqual(reset.json['run']['status'], 'reset')

        other = User(username='other', email='other@example.test', password_hash='not-a-real-password-hash')
        db.session.add(other); db.session.commit()
        with self.client.session_transaction() as session:
            session['uid'] = other.id; session['name'] = 'other'; session['role'] = 'user'
        self.assertEqual(self.client.post(f'/simulation/{first}/step').status_code, 404)

    def test_pause_resume_and_step_by_step_are_stateful(self):
        run_id = self.start('brute_force', 'single')['runs'][0]['id']
        before = self.client.post(f'/simulation/{run_id}/step').json['run']
        paused = self.client.post(f'/simulation/{run_id}/pause').json['run']
        self.assertEqual(paused['status'], 'paused')
        cursor = paused['cursor']
        unchanged = self.client.post(f'/simulation/{run_id}/step').json['run']
        self.assertEqual(unchanged['cursor'], cursor)
        resumed = self.client.post(f'/simulation/{run_id}/resume').json['run']
        self.assertEqual(resumed['status'], 'running')
        one_step = self.client.post(f'/simulation/{run_id}/step', json={'step_once': True}).json['run']
        self.assertEqual(one_step['cursor'], cursor+1)
        self.assertEqual(one_step['status'], 'paused')
        self.assertGreater(one_step['cursor'], before['cursor'])

        manual_id = self.start('dictionary_attack','single',execution_mode='step_by_step')['runs'][0]['id']
        manual = self.client.post(f'/simulation/{manual_id}/step').json['run']
        self.assertEqual((manual['status'],manual['cursor']),('paused',0))
        for expected_cursor in range(1, manual['expected_attempts']+1):
            manual=self.client.post(f'/simulation/{manual_id}/step',json={'step_once':True}).json['run']
            self.assertEqual(manual['cursor'],expected_cursor)
            if expected_cursor < manual['expected_attempts'] and manual['status']=='completed':
                break
        self.assertEqual(manual['status'],'completed')
        self.assertTrue(any(event['type']=='completed' for event in manual['events']))

    def test_sql_sandbox_runs_isolated_vulnerable_defended_comparison(self):
        started = self.client.post('/simulation/start', json={
            'simulation_category':'sql_injection','sql_scenario':'authentication_bypass',
            'defense_mode':'with_defense','speed':'fast','execution_mode':'continuous','compare':True,
        })
        self.assertEqual(started.status_code,200,started.get_data(as_text=True))
        self.assertEqual(len(started.json['runs']),2)
        final=[]
        for run in started.json['runs']:
            final.append(self.client.post(f"/simulation/{run['id']}/step").json['run'])
        vulnerable=next(run for run in final if not run['config']['defense'])
        defended=next(run for run in final if run['config']['defense'])
        self.assertEqual(vulnerable['status'],'completed')
        self.assertEqual(vulnerable['successful_attempts'],1)
        self.assertEqual(defended['blocked_attempts'],1)
        self.assertEqual(defended['successful_attempts'],0)
        self.assertTrue(all(run['scenario_type']=='sql_injection' for run in final))
        self.assertTrue(all('No SQL was parsed or executed' in run['events'][1]['detail'] for run in final if not run['config']['defense']))
        self.assertEqual(Report.query.filter_by(kind='simulation').count(),2)

    def test_xss_sandbox_uses_inert_and_encoded_output(self):
        started=self.client.post('/simulation/start',json={
            'simulation_category':'xss','xss_scenario':'stored_comment',
            'defense_mode':'with_defense','speed':'fast','execution_mode':'continuous','compare':True,
        })
        self.assertEqual(started.status_code,200,started.get_data(as_text=True))
        runs=[self.client.post(f"/simulation/{run['id']}/step").json['run'] for run in started.json['runs']]
        vulnerable=next(run for run in runs if not run['config']['defense'])
        defended=next(run for run in runs if run['config']['defense'])
        self.assertEqual(vulnerable['scenario_type'],'xss')
        self.assertIn('not rendered',vulnerable['events'][1]['detail'])
        self.assertIn('&lt;script&gt;',defended['events'][1]['detail'])
        self.assertEqual(defended['blocked_attempts'],1)

    def test_csrf_sandbox_records_state_change_and_defense(self):
        started=self.client.post('/simulation/start',json={
            'simulation_category':'csrf','csrf_scenario':'missing_token',
            'defense_mode':'with_defense','speed':'fast','execution_mode':'continuous','compare':True,
        })
        self.assertEqual(started.status_code,200,started.get_data(as_text=True))
        runs=[self.client.post(f"/simulation/{run['id']}/step").json['run'] for run in started.json['runs']]
        vulnerable=next(run for run in runs if not run['config']['defense'])
        defended=next(run for run in runs if run['config']['defense'])
        self.assertEqual(vulnerable['demo_state']['theme'],'light')
        self.assertEqual(defended['demo_state']['theme'],'dark')
        self.assertIn('state changed',vulnerable['events'][1]['detail'])
        self.assertEqual(defended['blocked_attempts'],1)

    def test_invalid_target_combinations_and_unlisted_attack_are_rejected(self):
        self.assertEqual(self.client.post('/simulation/start', json=[]).status_code, 400)
        for attack, targets in [('brute_force', 'multiple'), ('password_spraying', 'single'), ('external', 'single')]:
            response = self.client.post('/simulation/start', json={
                'attack_type': attack, 'target_mode': targets,
                'password_profile': 'weak', 'defense_mode': 'without_defense', 'speed': 'fast',
                'max_failed_attempts': 2,'execution_mode':'continuous',
            })
            self.assertEqual(response.status_code, 400)
        self.assertEqual(Report.query.filter_by(kind='simulation').count(), 0)

    def test_existing_simulation_page_renders_all_stages_and_controls(self):
        response = self.client.get('/simulation')
        self.assertEqual(response.status_code, 200)
        for label in (
            b'Advanced Attack Simulation', b'Simulation Setup', b'Password Attack Engine',
            b'Compare Attack vs Defense', b'Smart Defense Response', b'Attack Timeline',
            b'Detected Attack Type', b'Advanced Simulation Report', b'Maximum Failed Attempts',
            b'data-sim-comparison-chart',
            b'Step-by-Step', b'data-sim-pause', b'data-sim-resume', b'data-sim-next-step',
            b'value="sql_injection"',b'value="xss"',b'value="csrf"',
            b'data-sim-scene="password"',b'data-sim-scene="sql_injection"',
            b'data-sim-scene="xss"',b'data-sim-scene="csrf"',
            b'data-sim-event-feed',b'data-scene-sql-input',b'data-scene-xss-output',b'data-scene-csrf-validator',
        ):
            self.assertIn(label, response.data)
        endpoints = {rule.rule for rule in self.app.url_map.iter_rules()}
        for endpoint in ('/simulation/start', '/simulation/<int:report_id>/step',
                         '/simulation/<int:report_id>/stop', '/simulation/<int:report_id>/reset'):
            self.assertIn(endpoint, endpoints)


if __name__ == '__main__':
    unittest.main()
