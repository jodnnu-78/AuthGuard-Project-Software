import unittest

from simulation_csrf import initial_details, step, finalize_report


class CsrfSandboxTests(unittest.TestCase):
    def run_case(self, scenario, defense):
        details=initial_details({'csrf_scenario':scenario,'defense':defense},'test')
        return finalize_report(step(details,3))

    def test_missing_token_changes_only_unprotected_toy_state(self):
        vulnerable=self.run_case('missing_token',False)
        defended=self.run_case('missing_token',True)
        self.assertEqual(vulnerable['demo_state']['theme'],'light')
        self.assertEqual(defended['demo_state']['theme'],'dark')
        self.assertEqual(defended['blocked_attempts'],1)
        self.assertIn('remains dark',defended['events'][1]['detail'])

    def test_valid_token_allows_expected_state_change(self):
        result=self.run_case('valid_token',True)
        self.assertEqual(result['demo_state']['theme'],'light')
        self.assertEqual(result['successful_attempts'],1)
        self.assertEqual(result['classification']['name'],'Authorized state change')

    def test_invalid_token_blocked_and_manual_step_is_explicit(self):
        details=initial_details({'csrf_scenario':'invalid_token','defense':True},'test')
        details['status']='paused'; step(details,3)
        self.assertEqual(details['cursor'],0)
        result=finalize_report(step(details,3,step_once=True))
        self.assertEqual(result['demo_state']['theme'],'dark')
        self.assertEqual(result['classification']['name'],'CSRF request rejected')


if __name__=='__main__':
    unittest.main()
