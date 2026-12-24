import unittest
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from AuthGuard_Submission import analyze_url
from AuthGuard_Submission import url_threat


class URLThreatTests(unittest.TestCase):
    def test_feature_extraction_is_local_and_covers_url_structure(self):
        https = url_threat.extract_url_features('https://a.b.example.co.uk/login?id=1&next=%2Fhome')
        self.assertEqual(https['uses_https'], 1)
        self.assertEqual(https['subdomain_count'], 2)
        self.assertEqual(https['query_parameter_count'], 2)
        self.assertEqual(https['percent_escape_count'], 1)
        self.assertEqual(url_threat.hostname_group('https://mail.example.co.uk'), 'example.co.uk')

        ip_url = url_threat.extract_url_features('http://192.0.2.10/account')
        self.assertEqual(ip_url['is_ip_address'], 1)
        self.assertEqual(ip_url['uses_http'], 1)
        self.assertEqual(ip_url['suspicious_term_count'], 1)
        encoded = url_threat.extract_url_features('https://xn--bcher-kva.example/path%2fpart?q=1#section')
        self.assertEqual(encoded['has_punycode'], 1)
        self.assertEqual(encoded['fragment_length'], len('section'))
        self.assertGreater(url_threat.extract_url_features('https://' + 'a' * 80 + '.example/path')['hostname_length'], 70)

    def test_invalid_and_oversized_values_are_rejected_without_network_access(self):
        for value in ('', 'javascript:alert(1)', 'https://', 'https://example.com/' + 'a' * 2049):
            with self.subTest(value=value[:30]), self.assertRaises(ValueError):
                url_threat.extract_url_features(value)

    def test_missing_model_falls_back_and_heuristics_stay_available(self):
        with TemporaryDirectory() as folder:
            missing = Path(folder) / 'no_model.joblib'
            with patch.object(url_threat, 'MODEL_PATH', missing), \
                 patch.object(url_threat, '_MODEL_LOADED', False), \
                 patch.object(url_threat, '_MODEL', None):
                result = url_threat.analyze_url_ml('https://example.org')
            self.assertFalse(result['available'])
            self.assertIn('heuristic', result['message'])
        self.assertEqual(analyze_url('https://example.org')['risk'], 'Likely Safe')

    def test_assessment_and_comparison_use_real_model_or_explicit_fallback(self):
        result = url_threat.analyze_url_ml('http://192.0.2.7/login')
        comparison = url_threat.compare_url_assessments(analyze_url('http://192.0.2.7/login'), result)
        if result['available']:
            self.assertIn(result['class'], ('phishing', 'legitimate'))
            self.assertGreaterEqual(result['score'], 0)
            self.assertLessEqual(result['score'], 100)
            self.assertIn(comparison['status'], ('agree', 'disagree'))
            self.assertTrue(result['indicators'])
        else:
            self.assertEqual(comparison['status'], 'unavailable')

    def test_prediction_failure_and_assessment_disagreement_are_explicit(self):
        class BrokenModel:
            classes_ = [0, 1]
            def predict_proba(self, _rows):
                raise RuntimeError('model failure')

        broken = {'model': BrokenModel(), 'feature_names': list(url_threat.FEATURE_NAMES), 'threshold': .5}
        with patch.object(url_threat, '_load_model', return_value=broken):
            failed = url_threat.analyze_url_ml('https://example.org')
        self.assertFalse(failed['available'])
        self.assertIn('heuristic', failed['message'])

        safe = analyze_url('https://example.org')
        ml_phishing = {'available': True, 'class': 'phishing'}
        disagreement = url_threat.compare_url_assessments(safe, ml_phishing)
        self.assertEqual(disagreement['status'], 'disagree')
        self.assertIn('disagree', disagreement['message'])
        agreement = url_threat.compare_url_assessments(
            safe, {'available': True, 'class': 'legitimate'},
        )
        self.assertEqual(agreement['status'], 'agree')

    @unittest.skipUnless(url_threat.MODEL_PATH.is_file(), 'trained local model artifact is absent')
    def test_trained_model_predicts_both_classes(self):
        benign = url_threat.analyze_url_ml('https://www.southbankmosaics.com')
        phishing = url_threat.analyze_url_ml('http://192.0.2.1/login')
        self.assertEqual(benign['class'], 'legitimate')
        self.assertEqual(phishing['class'], 'phishing')


if __name__ == '__main__':
    unittest.main()
