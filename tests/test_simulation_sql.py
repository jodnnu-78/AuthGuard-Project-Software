import unittest

from simulation_sql import initial_details, step, finalize_report


class SqlInjectionSandboxTests(unittest.TestCase):
    def run_case(self, scenario, defense):
        details = initial_details({'sql_scenario': scenario, 'defense': defense}, 'test')
        step(details, 10)
        return finalize_report(details)

    def test_vulnerable_toy_rule_records_fixture_only_expansion(self):
        result = self.run_case('authentication_bypass', False)
        self.assertEqual(result['successful_attempts'], 1)
        self.assertEqual(result['status'], 'completed')
        self.assertIn('3 synthetic rows', result['final_status'])
        self.assertIn('No SQL was parsed or executed', result['events'][1]['detail'])
        self.assertEqual(result['classification']['name'], 'SQL injection pattern')

    def test_parameterized_defense_treats_input_as_literal(self):
        result = self.run_case('union_exposure', True)
        self.assertEqual(result['blocked_attempts'], 1)
        self.assertEqual(result['successful_attempts'], 0)
        self.assertIn('no records were returned', result['events'][1]['detail'])
        self.assertEqual(result['classification']['name'], 'Injection attempt blocked')

    def test_manual_step_advances_once_and_invalid_scenario_is_not_used(self):
        details = initial_details({'sql_scenario': 'authentication_bypass', 'defense': False}, 'test')
        details['status'] = 'paused'
        step(details, 10)
        self.assertEqual(details['cursor'], 0)
        step(details, 10, step_once=True)
        self.assertEqual(details['cursor'], 1)
        with self.assertRaises(KeyError):
            step(initial_details({'sql_scenario': 'unknown', 'defense': False}, 'test'), 10)


if __name__ == '__main__':
    unittest.main()
