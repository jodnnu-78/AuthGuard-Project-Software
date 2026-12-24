"""Toy SQL-injection demonstration; never connects to or executes SQL."""

from datetime import datetime, timezone

SCENARIOS = {
    'authentication_bypass': {
        'name': 'Authentication query manipulation',
        'payload': "' OR '1'='1",
    },
    'union_exposure': {
        'name': 'UNION-style result expansion',
        'payload': "' UNION SELECT demo_records --",
    },
}

FIXTURES = [
    {'username': 'demo-alex', 'secret': 'synthetic-1'},
    {'username': 'demo-blair', 'secret': 'synthetic-2'},
    {'username': 'demo-casey', 'secret': 'synthetic-3'},
]


def initial_details(config, started_at):
    details = {
        'version': 1, 'simulation_id': None, 'scenario_type': 'sql_injection',
        'config': dict(config), 'comparison': bool(config.get('comparison')),
        'started_at': started_at, 'ended_at': None,
        'status': 'running', 'final_status': 'Simulation running',
        'started_epoch': None, 'targets': ['isolated synthetic record set'],
        'expected_attempts': 1, 'cursor': 0, 'attempts': 0,
        'successful_attempts': 0, 'failed_attempts': 0, 'blocked_attempts': 0,
        'rate_limit_events': 0, 'lockout_events': 0, 'elapsed_ms': 0,
        'query_input': SCENARIOS[config['sql_scenario']]['payload'],
        'fixture_rows': len(FIXTURES), 'rows_returned': 0, 'query_result': 'Waiting for run',
        'events': [],
    }
    _event(details, 'system', 'Sandbox initialized', 'info',
           'Only three fixed synthetic records are available; AuthGuard database is never queried.')
    return details


def _event(details, category, description, status, detail):
    details['events'].append({
        'elapsed_ms': details.get('elapsed_ms', 0), 'category': category,
        'type': 'attempt' if category == 'attack' else 'blocked' if category == 'defense' else 'initialized',
        'description': description, 'status': status, 'detail': detail,
    })


def step(details, tick, step_once=False):
    if details['status'] not in ('running', 'paused') or details['cursor'] >= 1:
        return details
    if details['status'] == 'paused' and not step_once:
        return details
    config = details['config']
    payload = SCENARIOS[config['sql_scenario']]['payload']
    details['cursor'] = details['attempts'] = 1
    details['elapsed_ms'] = max(details['elapsed_ms'], round(tick, 1))
    if config['defense']:
        details['blocked_attempts'] = 1
        details['rows_returned'] = 0
        details['query_result'] = 'Literal input · 0 rows returned'
        _event(details, 'defense', 'Parameterized query rejected injection semantics', 'blocked',
               'The payload is treated as literal input; no records were returned.')
        details['final_status'] = 'Injection input treated as a literal value'
    else:
        details['successful_attempts'] = 1
        details['rows_returned'] = len(FIXTURES)
        if config['sql_scenario'] == 'authentication_bypass':
            result = f'{len(FIXTURES)} synthetic rows matched the toy tautology rule.'
        else:
            result = f'{len(FIXTURES)} synthetic rows were exposed by the toy result-expansion rule.'
        _event(details, 'attack', 'Unsafe query behavior simulated', 'warning',
               f"Fixed payload {payload!r}; {result} No SQL was parsed or executed.")
        details['final_status'] = result
        details['query_result'] = result
    details['status'] = 'completed'
    details['ended_at'] = datetime.now(timezone.utc).isoformat()
    _event(details, 'system', 'Simulation completed', 'complete', details['final_status'])
    return details


def finish(details, status):
    details['status'] = status
    details['ended_at'] = details.get('ended_at') or datetime.now(timezone.utc).isoformat()


def finalize_report(details):
    defended = details['config']['defense']
    details['classification'] = {
        'name': 'SQL injection pattern' if not defended else 'Injection attempt blocked',
        'explanation': ('The fixed SQL-like payload triggered only a deterministic toy rule.' if not defended
                        else 'The demo defense treated the entire supplied value as data using parameterized-query semantics.'),
        'evidence': details['final_status'],
        'indicators': ['Fixed educational payload', 'Synthetic fixture records only', 'No database query executed'],
    }
    details['recommendations'] = ['Use parameterized queries for every user-controlled value.',
                                  'Apply least-privilege database accounts and validate expected input.']
    details['defense_analysis'] = {'enabled': defended, 'rate_limiting_activated': False,
                                   'lockout_triggered': False, 'attempts_blocked': details['blocked_attempts']}
    return details
