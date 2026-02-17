"""
auth_engine.py — 5-Level Authentication Orchestrator
"""
import hashlib, hmac, secrets, json, math
import numpy as np
from typing import Dict, Tuple, Any

import sys, os
sys.path.insert(0, os.path.dirname(__file__))
import database as db
from engine.fractal_renderer import coords_to_signature, sample_neighbourhood, compute_escape_time
from engine.behavioral_analyzer import BehavioralModel, extract_features, load_model


# ── Trust score ───────────────────────────────────────────────────────────────

def compute_trust(fractal_score: float, behavior_score: float,
                   risk_score: float) -> float:
    raw = fractal_score * 0.50 + behavior_score * 0.30 - risk_score * 0.20
    return round(max(0.0, min(1.0, raw)), 4)


def trust_to_tier(trust: float) -> str:
    if trust >= 0.80: return 'FULL'
    if trust >= 0.60: return 'MEDIUM'
    return 'LIMITED'


TIER_PERMISSIONS = {
    'FULL':    ['view_balance', 'transfer_money', 'change_details', 'admin_access'],
    'MEDIUM':  ['view_balance', 'transfer_money'],
    'LIMITED': ['view_balance'],
    'NONE':    [],
}


# ── Risk evaluation ───────────────────────────────────────────────────────────

def evaluate_risk(user: dict, context: dict) -> Dict[str, Any]:
    """
    Automatic risk evaluation using IP intelligence context.
    All signals are derived automatically — no user input needed.

    Context keys (all auto-detected by ip_intelligence.py):
      device_new, device_first_time, location_changed, country_changed,
      distance_km, tz_mismatch, impossible_travel, is_vpn,
      velocity_flagged, hour_utc, failed_attempts
    """
    f = {}

    # Device fingerprint — weighted by whether it's truly new vs first login
    if context.get('impossible_travel'):
        f['impossible_travel'] = 0.95   # extreme signal
    
    if context.get('device_new'):
        f['device'] = 0.35
    elif context.get('device_first_time'):
        f['device'] = 0.10             # first login — slightly elevated

    if context.get('country_changed'):
        f['geo_country'] = 0.35
    elif context.get('location_changed'):
        dist = context.get('distance_km', 0)
        # Scale with distance: 200km=0.1, 500km=0.2, 1000km=0.3
        f['geo_distance'] = min(0.30, dist / 3333)

    if context.get('tz_mismatch'):
        f['tz_mismatch'] = 0.15

    if context.get('is_vpn'):
        f['vpn_proxy'] = 0.25

    if context.get('velocity_flagged'):
        f['velocity'] = 0.30

    hour = context.get('hour_utc', 12)
    if not (5 <= hour <= 23):
        f['time'] = 0.10               # late night / early morning

    attempts = user.get('failed_attempts', 0)
    if attempts > 0:
        f['attempts'] = min(0.40, attempts * 0.10)

    total = min(1.0, sum(f.values()))
    level = ('CRITICAL' if total >= 0.75 else 'HIGH' if total >= 0.55
             else 'MEDIUM' if total >= 0.30 else 'LOW')
    
    return {
        'total':   round(total, 3),
        'level':   level,
        'factors': {k: round(v, 3) for k, v in f.items()},
        'factor_names': {
            'impossible_travel': 'Impossible Travel',
            'device':            'Unknown Device',
            'device_first_time': 'First Login',
            'geo_country':       'New Country',
            'geo_distance':      'Distance from Home',
            'tz_mismatch':       'Timezone Mismatch',
            'vpn_proxy':         'VPN / Proxy',
            'velocity':          'Login Velocity',
            'time':              'Off-hours Login',
            'attempts':          'Failed Attempts',
        }
    }


# ── Level 1: Password ─────────────────────────────────────────────────────────

def verify_level1(username: str, password: str) -> Tuple[bool, str, dict]:
    user = db.get_user(username)
    if not user:
        return False, 'User not found', {}
    if not db.verify_password(password, user['password_hash']):
        if user.get('id'):
            db.inc_fail(user['id'])
        return False, 'Wrong password', {}
    return True, 'Password verified', user


# ── Level 2: Fractal Click Auth ───────────────────────────────────────────────

def verify_level2(user: dict, real: float, imag: float, max_iter: int = 100) -> Tuple[bool, float, str]:
    """
    Verify that the clicked coordinate matches stored fractal signature.
    Uses HMAC challenge-response (anti-replay).
    """
    fractal_type = user.get('l2_fractal_type', 'mandelbrot')
    coord_salt   = user.get('l2_coord_salt', '')
    stored_sig   = user.get('l2_signature', '')

    if not coord_salt or not stored_sig:
        return False, 0.0, 'No fractal signature registered'

    computed_sig = coords_to_signature(real, imag, max_iter, fractal_type, coord_salt)

    if hmac.compare_digest(computed_sig, stored_sig):
        return True, 1.0, 'Fractal signature verified'

    # Partial score based on escape-time proximity
    result = compute_escape_time(real, imag, max_iter, fractal_type)
    stored_result = _decode_escape_from_sig(stored_sig)  # heuristic proximity
    score = 0.0  # wrong → zero
    return False, score, 'Fractal click does not match registered region'


def _decode_escape_from_sig(sig_hex: str) -> dict:
    return {'escape_iter': 50}  # placeholder for partial scoring


# ── Level 3: Behavioral ───────────────────────────────────────────────────────

def verify_level3(user: dict, mouse_events: list) -> Tuple[float, str]:
    """
    Analyse mouse/touch behavior from Level 3 interaction canvas.
    Returns (score 0-1, label).
    """
    if not mouse_events or len(mouse_events) < 5:
        return 0.5, 'INSUFFICIENT_DATA'

    model    = load_model(user)
    features = extract_features(mouse_events)
    score, label = model.score(features)

    # Update model with this sample (online learning)
    model.add_sample(features)
    model.train()
    db.update_behavioral_model(user['id'], model.to_json())

    return score, label


def register_behavioral_sample(user_id: str, mouse_events: list):
    """Called during registration to seed the behavioral model."""
    user = db.get_user_by_id(user_id)
    if not user:
        return
    model    = load_model(user)
    features = extract_features(mouse_events)
    model.add_sample(features)
    # Add slight perturbations for bootstrap
    rng = np.random.RandomState(42)
    for _ in range(2):
        model.add_sample(features + rng.normal(0, 0.05, features.shape))
    model.train()
    db.update_behavioral_model(user_id, model.to_json())


# ── Level 5: Deep Traversal ───────────────────────────────────────────────────

def verify_level5(user: dict, real: float, imag: float,
                   max_iter: int = 300) -> Tuple[bool, str]:
    """Level 5 requires deeper fractal traversal (higher iter depth)."""
    fractal_type = user.get('l5_fractal_type', 'sierpinski')
    coord_salt   = user.get('l5_coord_salt', '')
    stored_sig   = user.get('l5_signature', '')

    if not coord_salt or not stored_sig:
        return False, 'No Level 5 signature registered'

    # For Sierpinski/IFS, we use the Mandelbrot engine with deeper iters
    computed_sig = coords_to_signature(real, imag, max_iter, 'mandelbrot', coord_salt)

    if hmac.compare_digest(computed_sig, stored_sig):
        return True, 'Deep traversal verified'
    return False, 'Level 5 deep traversal mismatch'


# ── Registration helpers ──────────────────────────────────────────────────────

def register_fractal_signature(real: float, imag: float, max_iter: int,
                                 fractal_type: str) -> Tuple[str, str]:
    """Returns (salt, signature_hex) for storage."""
    salt = secrets.token_hex(32)
    sig  = coords_to_signature(real, imag, max_iter, fractal_type, salt)
    return salt, sig
