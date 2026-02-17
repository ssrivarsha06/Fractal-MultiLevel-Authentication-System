"""
app.py — Fractal Geometry Authentication System v2
Flask web application — all 5 levels with visual fractal UI
"""
import sys, os, json, base64, secrets, math
from datetime import datetime
from functools import wraps

sys.path.insert(0, os.path.dirname(__file__))

from flask import (Flask, render_template, request, jsonify,
                   session, redirect, url_for, send_file)
import io

import database as db
from auth_engine import (
    verify_level1, verify_level2, verify_level3, verify_level5,
    register_fractal_signature, register_behavioral_sample,
    evaluate_risk, compute_trust, trust_to_tier, TIER_PERMISSIONS
)
from engine.ip_intelligence import (
    build_login_context, extract_registration_baseline
)
from engine.fractal_renderer import (
    render_mandelbrot, render_julia, render_barnsley_fern,
    render_fractal_flame, render_risk_fractal, render_sierpinski,
    render_ifs_tree, pixel_to_complex_mandelbrot, pixel_to_complex_julia,
    generate_click_preview, coords_to_signature
)
from engine.behavioral_analyzer import extract_features

app = Flask(__name__, template_folder='templates', static_folder='static')
app.secret_key = secrets.token_hex(32)
app.config['SESSION_COOKIE_HTTPONLY'] = True

db.init()


# ── Image endpoints ────────────────────────────────────────────────────────────

@app.route('/fractal/mandelbrot')
def fractal_mandelbrot():
    img = render_mandelbrot()
    return send_file(io.BytesIO(img), mimetype='image/png')

@app.route('/fractal/julia')
def fractal_julia():
    img = render_julia()
    return send_file(io.BytesIO(img), mimetype='image/png')

@app.route('/fractal/barnsley')
def fractal_barnsley():
    img = render_barnsley_fern()
    return send_file(io.BytesIO(img), mimetype='image/png')

@app.route('/fractal/flame')
def fractal_flame():
    seed = request.args.get('seed', 42, type=int)
    img = render_fractal_flame(seed=seed)
    return send_file(io.BytesIO(img), mimetype='image/png')

@app.route('/fractal/sierpinski')
def fractal_sierpinski():
    img = render_sierpinski()
    return send_file(io.BytesIO(img), mimetype='image/png')

@app.route('/fractal/ifs')
def fractal_ifs():
    img = render_ifs_tree()
    return send_file(io.BytesIO(img), mimetype='image/png')

@app.route('/fractal/risk')
def fractal_risk():
    level = request.args.get('level', 'LOW')
    img = render_risk_fractal(level)
    return send_file(io.BytesIO(img), mimetype='image/png')


# ── Page routes ────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/register')
def register_page():
    return render_template('register.html')


@app.route('/login')
def login_page():
    session.clear()
    return render_template('login.html')


@app.route('/level/<int:level>')
def level_page(level):
    if 'user_id' not in session:
        return redirect('/')
    if level == 2:
        return render_template('level2.html', fractal_type=session.get('l2_type','mandelbrot'))
    if level == 3:
        return render_template('level3.html')
    if level == 4:
        return render_template('level4.html',
                                risk=session.get('risk_level','LOW'),
                                risk_score=session.get('risk_score', 0))
    if level == 5:
        return render_template('level5.html')
    return redirect('/dashboard')


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session or session.get('auth_level', 0) < 1:
        return redirect('/')
    user  = db.get_user_by_id(session['user_id'])
    sess  = db.get_session(session.get('session_id',''))
    tier  = session.get('access_tier', 'LIMITED')
    perms = TIER_PERMISSIONS.get(tier, [])
    return render_template('dashboard.html',
                            user=user, sess=sess,
                            tier=tier, perms=perms,
                            trust=session.get('trust_score', 0),
                            level=session.get('auth_level', 1))


# ── API routes ─────────────────────────────────────────────────────────────────

@app.route('/api/register', methods=['POST'])
def api_register():
    data = request.get_json()
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()

    if len(username) < 3:
        return jsonify(ok=False, msg='Username must be ≥ 3 characters')
    if len(password) < 8:
        return jsonify(ok=False, msg='Password must be ≥ 8 characters')
    if db.get_user(username):
        return jsonify(ok=False, msg='Username already taken')

    # Level 2 fractal click
    l2_type = data.get('l2_fractal_type', 'mandelbrot')
    l2_px   = int(data.get('l2_px', 240))
    l2_py   = int(data.get('l2_py', 180))
    l2_iter = int(data.get('l2_iter', 100))

    if l2_type == 'julia':
        l2_real, l2_imag = pixel_to_complex_julia(l2_px, l2_py)
    else:
        l2_real, l2_imag = pixel_to_complex_mandelbrot(l2_px, l2_py)

    l2_salt, l2_sig = register_fractal_signature(l2_real, l2_imag, l2_iter, l2_type)

    # Level 5 fractal click
    l5_type = data.get('l5_fractal_type', 'mandelbrot')
    l5_px   = int(data.get('l5_px', 240))
    l5_py   = int(data.get('l5_py', 180))
    l5_iter = 300

    l5_real, l5_imag = pixel_to_complex_mandelbrot(l5_px, l5_py)
    l5_salt, l5_sig  = register_fractal_signature(l5_real, l5_imag, l5_iter, 'mandelbrot')

    pw_hash = db.hash_password(password)
    uid = db.create_user(username, pw_hash,
                          l2_type, l2_salt, l2_sig,
                          l5_type, l5_salt, l5_sig)
    if not uid:
        return jsonify(ok=False, msg='Registration failed — user may already exist')

    # Auto-capture device + geo baseline at registration (no user input needed)
    baseline = extract_registration_baseline(request, data.get('browser_tz',''))
    db.update_device_geo_baseline(uid,
        baseline['registered_device_id'],
        baseline['registered_geo'],
        baseline['registered_ip_hash'])
    db.log('REGISTER', f"{username} registered from {baseline['registered_ip_hash']}", uid)

    # Store reg data in session for behavioral seeding
    session['reg_user_id'] = uid
    return jsonify(ok=True, msg='Registration successful!', user_id=uid)


@app.route('/api/register/behavior', methods=['POST'])
def api_register_behavior():
    """Store behavioral sample collected during registration canvas."""
    data   = request.get_json()
    uid    = data.get('user_id') or session.get('reg_user_id')
    events = data.get('events', [])
    if uid and events:
        register_behavioral_sample(uid, events)
    return jsonify(ok=True)


@app.route('/api/login/level1', methods=['POST'])
def api_login_l1():
    data     = request.get_json()
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()

    ok, msg, user = verify_level1(username, password)
    if not ok:
        db.log('LOGIN_FAIL_L1', msg)
        return jsonify(ok=False, msg=msg)

    # Automatic context detection — IP, device fingerprint, geo (no user input)
    browser_tz = data.get('browser_tz', '')
    ctx = build_login_context(request, user, browser_tz)
    ctx['failed_attempts'] = user.get('failed_attempts', 0)

    risk = evaluate_risk(user, ctx)

    # Store context in session for Level 4 display
    session['login_ctx'] = {
        'ip':            ctx['display']['ip'],
        'location':      ctx['display']['location'],
        'country':       ctx['display']['country'],
        'browser':       ctx['display']['browser'],
        'os':            ctx['display']['os'],
        'device_status': ctx['display']['device_status'],
        'distance_km':   ctx['display']['distance_km'],
        'is_vpn':        ctx.get('is_vpn', False),
        'impossible_travel': ctx.get('impossible_travel', False),
        'geo_raw':       ctx['geo'],
    }

    sid = db.create_session(user['id'], level=1, access='VIEW_ONLY',
                             risk=risk['level'])
    db.update_session(sid, risk_level=risk['level'])

    session['user_id']     = user['id']
    session['username']    = user['username']
    session['session_id']  = sid
    session['auth_level']  = 1
    session['access_tier'] = 'VIEW_ONLY'
    session['risk_level']  = risk['level']
    session['risk_score']  = risk['total']
    session['l2_type']     = user.get('l2_fractal_type', 'mandelbrot')
    session['trust_score'] = 0.0

    db.log('LOGIN_L1_OK', f'{username} passed L1', user['id'])
    return jsonify(ok=True, msg='Password verified', risk=risk['level'],
                   next='/level/2')


@app.route('/api/login/level2', methods=['POST'])
def api_login_l2():
    if 'user_id' not in session:
        return jsonify(ok=False, msg='Session expired')

    data    = request.get_json()
    px, py  = int(data.get('px', 0)), int(data.get('py', 0))
    max_iter= int(data.get('max_iter', 100))
    user    = db.get_user_by_id(session['user_id'])

    l2_type = user.get('l2_fractal_type', 'mandelbrot')
    if l2_type == 'julia':
        real, imag = pixel_to_complex_julia(px, py)
    else:
        real, imag = pixel_to_complex_mandelbrot(px, py)

    ok, score, msg = verify_level2(user, real, imag, max_iter)

    session['fractal_score'] = score
    db.update_session(session['session_id'], fractal_score=score)

    if not ok:
        db.inc_fail(user['id'])
        db.log('LOGIN_FAIL_L2', f'Wrong click: ({real:.4f},{imag:.4f})', user['id'])
        return jsonify(ok=False, msg=msg, real=real, imag=imag)

    session['auth_level']  = 2
    session['access_tier'] = 'TRANSACT'
    db.update_session(session['session_id'], level=2, access_tier='TRANSACT')
    db.log('LOGIN_L2_OK', f'Fractal verified ({real:.4f},{imag:.4f})', user['id'])

    return jsonify(ok=True, msg='Fractal region verified!',
                   real=real, imag=imag, next='/level/3')


@app.route('/api/login/level3', methods=['POST'])
def api_login_l3():
    if 'user_id' not in session:
        return jsonify(ok=False, msg='Session expired')

    data   = request.get_json()
    events = data.get('events', [])
    user   = db.get_user_by_id(session['user_id'])

    bscore, label = verify_level3(user, events)

    session['behavior_score'] = bscore
    session['auth_level']     = max(session.get('auth_level', 0), 3)
    db.update_session(session['session_id'], level=3, behavior_score=bscore)

    # Compute intermediate trust
    trust = compute_trust(
        session.get('fractal_score', 0),
        bscore,
        session.get('risk_score', 0)
    )
    session['trust_score'] = trust

    db.log('LOGIN_L3', f'Behavior: {label} score={bscore:.3f}', user['id'])

    passed = label != 'ANOMALY'
    return jsonify(ok=passed, score=bscore, label=label, trust=trust,
                   msg=f'Behaviour analysis: {label} (score={bscore:.2f})',
                   next='/level/4')


@app.route('/api/login/level4', methods=['POST'])
def api_login_l4():
    if 'user_id' not in session:
        return jsonify(ok=False, msg='Session expired')

    data = request.get_json()
    user = db.get_user_by_id(session['user_id'])

    # Use automatically-detected context from Level 1 (no user input)
    ctx = session.get('login_ctx', {})
    auto_ctx = {
        'device_new':        ctx.get('device_status') == 'New device',
        'device_first_time': ctx.get('device_status') == 'First login',
        'location_changed':  ctx.get('distance_km', 0) > 200,
        'country_changed':   ctx.get('geo_raw', {}).get('country_code','') !=
                              json.loads(user.get('registered_geo') or '{}').get('country_code',''),
        'distance_km':       ctx.get('distance_km', 0),
        'tz_mismatch':       False,
        'impossible_travel': ctx.get('impossible_travel', False),
        'is_vpn':            ctx.get('is_vpn', False),
        'velocity_flagged':  False,
        'hour_utc':          datetime.utcnow().hour,
        'failed_attempts':   user.get('failed_attempts', 0),
    }
    risk = evaluate_risk(user, auto_ctx)
    
    # Update last-login geo after successful Level 4
    import hashlib as _hl
    geo_raw = ctx.get('geo_raw', {})
    import json as _json
    db.update_last_login_geo(user['id'], _json.dumps(geo_raw),
                              _hl.sha256(ctx.get('ip','').encode()).hexdigest()[:16])
    session['risk_score'] = risk['total']
    session['risk_level'] = risk['level']
    session['auth_level'] = max(session.get('auth_level', 0), 4)

    # Recompute trust with updated risk
    trust = compute_trust(
        session.get('fractal_score', 0.8),
        session.get('behavior_score', 0.7),
        risk['total']
    )
    tier  = trust_to_tier(trust)
    session['trust_score'] = trust
    session['access_tier'] = tier

    db.update_session(session['session_id'], level=4,
                      trust_score=trust, access_tier=tier,
                      risk_level=risk['level'])
    db.inc_login(user['id'])

    db.log('LOGIN_L4', f'Risk={risk["level"]} trust={trust:.3f} tier={tier}', user['id'])

    # Decide next level
    if data.get('wants_admin') and tier == 'FULL':
        next_url = '/level/5'
    else:
        next_url = '/dashboard'

    # Build display context from session (auto-detected at Level 1)
    sess_ctx = session.get('login_ctx', {})
    display_ctx = {
        'ip':               sess_ctx.get('ip', 'Unknown'),
        'location':         sess_ctx.get('location', 'Unknown'),
        'country':          sess_ctx.get('country', 'Unknown'),
        'browser':          sess_ctx.get('browser', 'Unknown'),
        'os':               sess_ctx.get('os', 'Unknown'),
        'device_status':    sess_ctx.get('device_status', 'Unknown'),
        'distance_km':      sess_ctx.get('distance_km', 0),
        'is_vpn':           sess_ctx.get('is_vpn', False),
        'impossible_travel':sess_ctx.get('impossible_travel', False),
        'country_changed':  auto_ctx.get('country_changed', False),
    }

    return jsonify(ok=True, risk=risk, trust=trust, tier=tier,
                   perms=TIER_PERMISSIONS[tier], next=next_url,
                   display=display_ctx)


@app.route('/api/login/level5', methods=['POST'])
def api_login_l5():
    if 'user_id' not in session:
        return jsonify(ok=False, msg='Session expired')

    data    = request.get_json()
    px, py  = int(data.get('px', 0)), int(data.get('py', 0))
    user    = db.get_user_by_id(session['user_id'])

    real, imag = pixel_to_complex_mandelbrot(px, py)
    ok, msg    = verify_level5(user, real, imag, 300)

    if not ok:
        db.log('LOGIN_FAIL_L5', msg, user['id'])
        return jsonify(ok=False, msg=msg)

    session['auth_level']  = 5
    session['access_tier'] = 'FULL'
    db.update_session(session['session_id'], level=5, access_tier='FULL')
    db.log('LOGIN_L5_OK', 'Admin access granted', user['id'])

    return jsonify(ok=True, msg='Deep traversal verified — full admin access granted',
                   next='/dashboard')


@app.route('/api/click_preview', methods=['POST'])
def api_click_preview():
    """Returns info about a fractal point (entropy, escape time) for UI feedback."""
    data  = request.get_json()
    px, py = int(data.get('px', 0)), int(data.get('py', 0))
    ftype  = data.get('fractal_type', 'mandelbrot')

    if ftype == 'julia':
        real, imag = pixel_to_complex_julia(px, py)
    else:
        real, imag = pixel_to_complex_mandelbrot(px, py)

    preview = generate_click_preview(real, imag, ftype)
    return jsonify(preview)


@app.route('/api/logout', methods=['POST'])
def api_logout():
    sid = session.get('session_id')
    uid = session.get('user_id')
    if sid: db.close_session(sid)
    if uid: db.log('LOGOUT', '', uid)
    session.clear()
    return jsonify(ok=True)


@app.route('/api/audit')
def api_audit():
    if session.get('access_tier') not in ('FULL',):
        return jsonify(ok=False, msg='Insufficient permissions')
    return jsonify(logs=db.get_audit(30))


if __name__ == '__main__':
    print("\n  🔐 Fractal Auth v2 — Starting on http://localhost:5050\n")
    app.run(debug=True, port=5050, host='0.0.0.0')
