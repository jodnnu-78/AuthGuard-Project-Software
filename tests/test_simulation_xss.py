import unittest

from simulation_xss import initial_details, step, finalize_report


class XssSandboxTests(unittest.TestCase):
    def test_vulnerable_demo_only_records_hypothetical_sink(self):
        details = initial_details({'xss_scenario':'stored_comment','defense':False}, 'test')
        result = finalize_report(step(details, 5))
        self.assertEqual(result['classification']['name'], 'XSS output risk')
        self.assertIn('not rendered', result['events'][1]['detail'])
        self.assertNotIn('<script>', result['events'][1]['detail'])

    def test_defended_output_is_html_escaped_and_inert(self):
        details = initial_details({'xss_scenario':'attribute_context','defense':True}, 'test')
        result = finalize_report(step(details, 5))
        self.assertEqual(result['classification']['name'], 'XSS payload safely encoded')
        self.assertIn('&lt;img', result['events'][1]['detail'])
        self.assertIn('&quot;', result['events'][1]['detail'])
        self.assertEqual(result['blocked_attempts'], 1)

    def test_step_mode_waits_until_explicit_step(self):
        details = initial_details({'xss_scenario':'stored_comment','defense':False}, 'test')
        details['status'] = 'paused'
        step(details, 5)
        self.assertEqual(details['cursor'], 0)
        step(details, 5, step_once=True)
        self.assertEqual((details['cursor'], details['status']), (1, 'completed'))


if __name__ == '__main__':
    unittest.main()
