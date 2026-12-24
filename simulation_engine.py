"""Deterministic, isolated attack demonstrations using synthetic fixtures only."""

import hmac
from datetime import datetime, timezone


ATTACKS = {
    'brute_force': {
        'name': 'Brute Force',
        'explanation': 'Repeatedly tries candidate passwords against one demo account.',
        'recommendations': ['Use a long, unique password.', 'Apply per-account throttling and temporary lockouts.'],
    },
    'dictionary_attack': {
        'name': 'Dictionary Attack',
        'explanation': 'Tries a small, fixed educational wordlist against one demo account.',
        'recommendations': ['Avoid common words and predictable variations.', 'Use a password manager to create unique passwords.'],
    },
    'password_spraying': {
        'name': 'Password Spraying',
        'explanation': 'Tries a few shared candidates across several internal demo accounts; low per-account volume can evade simplistic per-account-only monitoring.',
        'recommendations': ['Use per-source and cross-account rate limits.', 'Alert on one source failing against many accounts.'],
    },
    'credential_stuffing': {
        'name': 'Credential Stuffing',
        'explanation': 'Tests fabricated previously exposed-style username/password pairs against synthetic accounts to demonstrate the risk of password reuse.',
        'recommendations': ['Never reuse passwords across services.', 'Use multi-factor authentication and breached-password screening.'],
    },
}

PROFILES = {
    'weak': {
        'demo-alpha': 'demo2024', 'demo-beta': 'demo2024', 'demo-gamma': 'demo2024',
    },
    'medium': {
        'demo-alpha': 'Coffee!Maple42', 'demo-beta': 'Spring#Orbit28', 'demo-gamma': 'Cedar!Harbor55',
    },
    'strong': {
        'demo-alpha': 'River!Cloud#91', 'demo-beta': 'Vivid#Cedar803', 'demo-gamma': 'Copper!Stone!44',
    },
}
ATTEMPT_LIMIT = 12
LOCKOUT_TICKS = 6


def demo_accounts(target_mode):
    return ['demo-alpha'] if target_mode == 'single' else list(PROFILES['weak'])


def attempt_sequence(config):
    """Return synthetic account/candidate pairs; callers must never persist values."""
    scenario, profile = config['attack_type'], config['password_profile']
    targets = demo_accounts(config['target_mode'])
    passwords = PROFILES[profile]
    if scenario == 'brute_force':
        candidates = {
            'weak': ['123456', 'password', 'letmein', 'welcome1', 'spring2025', 'qwerty', 'authguard', 'demo2024'],
            'medium': ['123456', 'password', 'letmein', 'welcome1', 'spring2025', 'qwerty', 'authguard', 'Coffee!Maple42'],
            'strong': ['123456', 'password', 'letmein', 'welcome1', 'spring2025', 'qwerty', 'authguard', 'Coffee!Maple42'],
        }[profile]
        return [(targets[0], candidate, 'sequential_guessing', i) for i, candidate in enumerate(candidates)]
    if scenario == 'dictionary_attack':
        candidates = {
            'weak': ['123456', 'password', 'letmein', 'demo2024', 'welcome1'],
            'medium': ['123456', 'password', 'welcome1', 'Coffee!Maple42', 'Spring#Orbit28'],
            'strong': ['123456', 'password', 'welcome1', 'Coffee!Maple42', 'Spring#Orbit28'],
        }[profile]
        return [(targets[0], candidate, 'educational_wordlist', i) for i, candidate in enumerate(candidates)]
    if scenario == 'password_spraying':
        candidates = {
            'weak': ['password123', 'letmein', 'demo2024', 'demo2024'],
            'medium': ['Spring#Orbit28', 'Coffee!Maple42', 'Cedar!Harbor55', 'password123'],
            'strong': ['Spring#Orbit28', 'Coffee!Maple42', 'Cedar!Harbor55', 'password123'],
        }[profile]
        return [(account, candidate, 'shared_candidate_spray', i)
                for i, candidate in enumerate(candidates) for account in targets]
    if scenario == 'credential_stuffing':
        # Fabricated incorrect pairs followed by synthetic reused-password pairs.
        pairs = [(account, f'fabricated-wrong-{round_no}-{account}')
                 for round_no in (1, 2) for account in targets]
        pairs += [(account, passwords[account]) for account in targets]
        pairs += [(account, passwords[account]) for account in targets]
        return [(account, candidate, 'fabricated_credential_pair', i)
                for i, (account, candidate) in enumerate(pairs)]
    return []


def expected_attempts(config):
    return min(len(attempt_sequence(config)), ATTEMPT_LIMIT)


def initial_details(config, started_at):
    targets = demo_accounts(config['target_mode'])
    sequence = attempt_sequence(config)[:ATTEMPT_LIMIT]
    candidate_count = len({candidate for _account, candidate, _method, _index in sequence})
    mode = 'comparison' if config.get('comparison') else ('with_defense' if config['defense'] else 'without_defense')
    details = {
        'version': 1,
        'scenario_type': 'password',
        'simulation_id': None,
        'config': {key: value for key, value in config.items() if key != 'comparison'},
        'comparison': bool(config.get('comparison')),
        'started_at': started_at,
        'ended_at': None,
        'status': 'running',
        'final_status': 'Simulation running',
        'defense_mode': mode,
        'targets': targets,
        'expected_attempts': expected_attempts(config),
        'candidate_count': candidate_count,
        'synthetic_pair_count': len(sequence) if config['attack_type']=='credential_stuffing' else 0,
        'cursor': 0,
        'attempts': 0,
        'successful_attempts': 0,
        'failed_attempts': 0,
        'blocked_attempts': 0,
        'rate_limit_events': 0,
        'lockout_events': 0,
        'events': [],
        'account_state': {name: {'failures': 0, 'locked_until': 0} for name in targets},
        'elapsed_ms': 0,
        'maximum_failed_attempts': config['max_failed_attempts'] if config['defense'] else None,
        'lockout_ticks': LOCKOUT_TICKS if config['defense'] else None,
    }
    record_event(details, 'started', 'Simulation started', 'info', 'Synthetic local targets initialized.')
    record_event(details, 'initialized', 'Attack scenario initialized', 'info',
                 f"{ATTACKS[config['attack_type']]['name']} · {len(targets)} synthetic target(s).")
    return details


def record_event(details, event_type, description, status, detail):
    category = ('defense' if event_type in ('blocked','rate_limited','locked','unlocked')
                else 'attack' if event_type=='attempt' else 'system')
    details['events'].append({
        'elapsed_ms': round(details.get('elapsed_ms', 0), 1),
        'type': event_type,
        'description': description,
        'status': status,
        'category': category,
        'detail': detail,
    })


def step(details, tick, step_once=False):
    """Process one actual deterministic attempt and append the resulting events."""
    config = details['config']
    sequence = attempt_sequence(config)[:ATTEMPT_LIMIT]
    index = details['cursor']
    if index >= len(sequence) or details['status'] not in ('running','paused'):
        return details
    if details['status']=='paused' and not step_once:
        return details
    account, candidate, method, candidate_index = sequence[index]
    state = details['account_state'][account]
    details['cursor'] += 1
    details['attempts'] += 1
    details['elapsed_ms'] = max(details['elapsed_ms'], round(tick, 1))

    if config['defense'] and state['locked_until']:
        if details['cursor'] < state['locked_until']:
            details['blocked_attempts'] += 1
            record_event(details, 'blocked', 'Further attempt blocked', 'blocked',
                         f'{account} is temporarily locked by the simulation defense.')
            if details['cursor'] >= len(sequence):
                details['final_status'] = 'Candidate list exhausted under simulation defenses'
                finish(details, 'completed')
            elif step_once:
                details['status']='paused'
                details['final_status']='Paused for step-by-step review'
            return details
        state['locked_until'] = 0
        state['failures'] = 0
        record_event(details, 'unlocked', 'Demo account unlocked', 'recovered',
                     f'{account} recovered after the simulated lockout interval.')

    matched = hmac.compare_digest(candidate, PROFILES[config['password_profile']][account])
    attempt_status = 'success' if matched else 'failed'
    description = 'Successful synthetic authentication attempt' if matched else 'Failed attempt detected'
    detail = f'{account} · {method.replace("_", " ")} · candidate {candidate_index + 1}.'
    if method == 'educational_wordlist':
        detail = f'{account} · local educational wordlist candidate “{candidate}” tested.'
    record_event(details, 'attempt', description, attempt_status, detail)
    # Metadata contains no candidate text or credential value.
    details['events'][-1].update({'target': account, 'method': method, 'candidate_index': candidate_index})
    if matched:
        details['successful_attempts'] += 1
        state['failures'] = 0
        details['final_status'] = 'Synthetic demo password matched'
        finish(details, 'completed')
    else:
        details['failed_attempts'] += 1
        if config['defense']:
            state['failures'] += 1
            if state['failures'] >= config['max_failed_attempts']:
                details['rate_limit_events'] += 1
                details['lockout_events'] += 1
                state['locked_until'] = details['cursor'] + LOCKOUT_TICKS
                record_event(details, 'rate_limited', 'Rate limiting activated', 'warning',
                             f'{account} reached the simulated failed-attempt threshold.')
                record_event(details, 'locked', 'Demo account temporarily locked', 'blocked',
                             f'{account} will recover after {LOCKOUT_TICKS} simulated attempt intervals.')
    if details['status'] in ('running','paused') and details['cursor'] >= len(sequence):
        details['final_status'] = 'Candidate list exhausted'
        finish(details, 'completed')
    elif details['status']=='running' and step_once:
        details['status']='paused'
        details['final_status']='Paused for step-by-step review'
    return details


def finish(details, status):
    details['status'] = status
    if not details.get('ended_at'):
        details['ended_at'] = datetime.now(timezone.utc).isoformat()
    if status == 'completed':
        record_event(details, 'completed', 'Simulation completed', 'complete', details['final_status'])


def classify(details):
    """Identify the attack from the actual method markers and observed attempt pattern."""
    scenario = details['config']['attack_type']
    attempts = [event for event in details['events'] if event['type'] == 'attempt']
    methods = {event.get('method') for event in attempts}
    targets = {event.get('target') for event in attempts}
    candidate_indexes = [event.get('candidate_index') for event in attempts]
    if scenario == 'brute_force' and methods == {'sequential_guessing'} and len(targets) <= 1:
        evidence = 'Sequential candidates were tested against a single synthetic account.'
        indicators = ['One synthetic target account', 'Sequential guess order', 'Observed attempt and failure counts']
    elif scenario == 'dictionary_attack' and methods == {'educational_wordlist'} and len(targets) <= 1:
        evidence = 'Candidates came from the fixed local educational wordlist and targeted one account.'
        indicators = ['Fixed local educational wordlist', 'One synthetic target account', 'Actual candidates shown in attempt events']
    elif scenario == 'password_spraying' and methods == {'shared_candidate_spray'} and len(targets) > 1:
        evidence = f'{len(targets)} demo accounts were tested using a limited shared candidate sequence.'
        indicators = ['Multiple synthetic target accounts', 'Shared candidate positions across targets', 'Low-volume per-account attempt pattern']
    elif scenario == 'credential_stuffing' and methods == {'fabricated_credential_pair'} and len(targets) > 1:
        evidence = 'Recorded attempts used fabricated username/password pairs across multiple demo accounts.'
        indicators = ['Fabricated username/password pairs', 'Multiple synthetic target accounts', 'Reused synthetic password fixtures']
    else:
        return {'name': 'Unclassified simulation', 'explanation': 'Recorded behavior did not meet a scenario identification rule.', 'evidence': 'Insufficient matching attempt events.'}
    if candidate_indexes and scenario == 'password_spraying':
        evidence += f' Candidate positions observed: {len(set(candidate_indexes))}.'
    return {'name': ATTACKS[scenario]['name'], 'explanation': ATTACKS[scenario]['explanation'],
            'evidence': evidence, 'indicators': indicators}


def finalize_report(details):
    detection = classify(details)
    details['classification'] = detection
    details['recommendations'] = ATTACKS[details['config']['attack_type']]['recommendations']
    details['defense_analysis'] = {
        'enabled': bool(details['config']['defense']),
        'rate_limiting_activated': details['rate_limit_events'] > 0,
        'lockout_triggered': details['lockout_events'] > 0,
        'attempts_blocked': details['blocked_attempts'],
    }
    return details
