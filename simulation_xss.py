"""Inert XSS training scenario; submitted markup is never rendered or executed."""

import html
from datetime import datetime, timezone

SCENARIOS = {
    'stored_comment': {
        'name': 'Stored comment output',
        'payload': '<script>demo()</script>',
    },
    'attribute_context': {
        'name': 'HTML attribute context',
        'payload': '"><img src=x onerror=demo()>',
    },
}


def initial_details(config, started_at):
    return {
        'version': 1, 'simulation_id': None, 'scenario_type': 'xss',
        'config': dict(config), 'comparison': bool(config.get('comparison')),
        'started_at': started_at, 'ended_at': None, 'status': 'running',
        'final_status': 'Simulation running', 'started_epoch': None,
        'targets': ['synthetic text-only comment sink'], 'expected_attempts': 1,
        'input_sample': SCENARIOS[config['xss_scenario']]['payload'],
        'rendering_context': 'comment text' if config['xss_scenario']=='stored_comment' else 'HTML attribute',
        'output_preview': 'Waiting for run', 'unsafe_output_count': 0,
        'encoded_output_count': 0, 'scripts_executed': 0,
        'cursor': 0, 'attempts': 0, 'successful_attempts': 0,
        'failed_attempts': 0, 'blocked_attempts': 0, 'rate_limit_events': 0,
        'lockout_events': 0, 'elapsed_ms': 0, 'events': [{
            'elapsed_ms': 0, 'category': 'system', 'type': 'initialized',
            'description': 'Inert XSS sandbox initialized', 'status': 'info',
            'detail': 'The sample is stored and displayed only as text; no browser HTML sink is used.',
        }],
    }


def step(details, tick, step_once=False):
    if details['status'] not in ('running', 'paused') or details['cursor'] >= 1:
        return details
    if details['status'] == 'paused' and not step_once:
        return details
    scenario = SCENARIOS[details['config']['xss_scenario']]
    safe_output = html.escape(scenario['payload'], quote=True)
    defended = details['config']['defense']
    details['cursor'] = details['attempts'] = 1
    details['elapsed_ms'] = max(details['elapsed_ms'], round(tick, 1))
    details['blocked_attempts'] = int(defended)
    details['successful_attempts'] = int(not defended)
    details['encoded_output_count'] = int(defended)
    details['unsafe_output_count'] = int(not defended)
    details['scripts_executed'] = 0
    details['output_preview'] = safe_output if defended else scenario['payload']
    details['events'].append({
        'elapsed_ms': details['elapsed_ms'], 'category': 'defense' if defended else 'attack',
        'type': 'output_encoded' if defended else 'unsafe_output_simulated',
        'description': 'Output context encoded' if defended else 'Unsafe output behavior simulated',
        'status': 'blocked' if defended else 'warning',
        'detail': (f'Encoded inert display sample: {safe_output}' if defended else
                   'The toy sink records a hypothetical unescaped-output condition; payload is not rendered.'),
    })
    details['final_status'] = ('Sample safely encoded for its output context' if defended
                               else 'Hypothetical unsafe output path identified')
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
    details['classification'] = {
        'name': 'XSS output risk' if not defended else 'XSS payload safely encoded',
        'explanation': ('Untrusted text would reach a hypothetical HTML context without encoding.' if not defended
                        else 'Context-appropriate HTML encoding makes the supplied sample inert text.'),
        'evidence': details['final_status'],
        'indicators': ['Fixed inert educational payload', 'No HTML rendering or script execution', 'Synthetic sink only'],
    }
    details['recommendations'] = ['Apply context-aware output encoding.',
                                  'Use safe templating defaults and avoid inserting untrusted strings with innerHTML.']
    details['defense_analysis'] = {'enabled': defended, 'rate_limiting_activated': False,
                                   'lockout_triggered': False, 'attempts_blocked': details['blocked_attempts']}
    return details
