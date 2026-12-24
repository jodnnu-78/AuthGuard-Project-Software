"""CSRF exercise over an isolated in-memory preference state."""

from datetime import datetime, timezone

SCENARIOS = {
    'missing_token': {'name': 'Cross-site request without token', 'token': None},
    'valid_token': {'name': 'Request with valid anti-CSRF token', 'token': 'demo-valid-token'},
    'invalid_token': {'name': 'Request with invalid anti-CSRF token', 'token': 'attacker-controlled-token'},
}
EXPECTED_TOKEN = 'demo-valid-token'


def initial_details(config, started_at):
    state = {'theme': 'dark'}
    return {
        'version': 1, 'simulation_id': None, 'scenario_type': 'csrf',
        'config': dict(config), 'comparison': bool(config.get('comparison')),
        'started_at': started_at, 'ended_at': None, 'status': 'running',
        'final_status': 'Simulation running', 'started_epoch': None,
        'targets': ['isolated demo preference state'], 'expected_attempts': 1,
        'cursor': 0, 'attempts': 0, 'successful_attempts': 0,
        'failed_attempts': 0, 'blocked_attempts': 0, 'rate_limit_events': 0,
        'lockout_events': 0, 'elapsed_ms': 0, 'events': [{
            'elapsed_ms': 0, 'category': 'system', 'type': 'initialized',
            'description': 'CSRF sandbox initialized', 'status': 'info',
            'detail': 'Only an in-memory synthetic preference is used; AuthGuard state is untouched.',
        }],
        'demo_state': state,
        'request_source': 'same-origin training request' if config['csrf_scenario']=='valid_token' else 'untrusted cross-site source',
        'token_validated': None, 'request_accepted': None,
        'action': 'Set demo theme to light',
    }


def step(details, tick, step_once=False):
    if details['status'] not in ('running', 'paused') or details['cursor'] >= 1:
        return details
    if details['status'] == 'paused' and not step_once:
        return details
    before = details['demo_state']['theme']
    request_token = SCENARIOS[details['config']['csrf_scenario']]['token']
    accepted = not details['config']['defense'] or request_token == EXPECTED_TOKEN
    details['token_validated'] = request_token == EXPECTED_TOKEN
    details['request_accepted'] = accepted
    details['cursor'] = details['attempts'] = 1
    details['elapsed_ms'] = max(details['elapsed_ms'], round(tick, 1))
    if accepted:
        details['demo_state']['theme'] = 'light'
        details['successful_attempts'] = 1
        category, event_type, status = 'attack', 'state_changed', 'warning' if not details['config']['defense'] else 'success'
        description = 'Synthetic preference changed'
        detail = f"Request accepted; isolated theme state changed from {before} to {details['demo_state']['theme']}."
    else:
        details['blocked_attempts'] = 1
        category, event_type, status = 'defense', 'request_rejected', 'blocked'
        description = 'Request rejected by anti-CSRF token check'
        detail = f'Token validation failed; isolated theme state remains {before}.'
    details['events'].append({'elapsed_ms': details['elapsed_ms'], 'category': category,
        'type': event_type, 'description': description, 'status': status, 'detail': detail})
    details['final_status'] = 'Synthetic state changed' if accepted else 'Request blocked; synthetic state unchanged'
    details['status'] = 'completed'
    details['ended_at'] = datetime.now(timezone.utc).isoformat()
    details['events'].append({'elapsed_ms': details['elapsed_ms'], 'category': 'system',
        'type': 'completed', 'description': 'Simulation completed', 'status': 'complete',
        'detail': details['final_status']})
    return details


def finish(details, status):
    details['status'] = status
    details['ended_at'] = details.get('ended_at') or datetime.now(timezone.utc).isoformat()


def finalize_report(details):
    defended = details['config']['defense']
    changed = details['demo_state']['theme'] != 'dark'
    details['classification'] = {
        'name': 'CSRF state-change risk' if changed and not defended else 'CSRF request rejected' if not changed else 'Authorized state change',
        'explanation': ('The unprotected demo accepted a request without validating a token.' if changed and not defended
                        else 'The request was rejected because its anti-CSRF token was missing or invalid.' if not changed
                        else 'The demo accepted a request carrying the expected token.'),
        'evidence': details['final_status'],
        'indicators': ['Token validation outcome recorded', 'Synthetic preference before/after state recorded', 'No AuthGuard state changed'],
    }
    details['recommendations'] = ['Require unpredictable anti-CSRF tokens on state-changing requests.',
                                  'Use SameSite cookies as an additional layer and validate request origins where appropriate.']
    details['defense_analysis'] = {'enabled': defended, 'rate_limiting_activated': False,
                                   'lockout_triggered': False, 'attempts_blocked': details['blocked_attempts']}
    return details
