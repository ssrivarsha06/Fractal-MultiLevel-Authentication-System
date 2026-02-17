"""
engine/fractal_renderer.py
Generates fractal images and extracts authentication coordinates from user clicks.
All 5 fractal families: Mandelbrot, Julia, Barnsley Fern, Sierpinski, IFS Flames
"""

import numpy as np
import math
import io
import random
import hashlib
import json
from PIL import Image, ImageDraw, ImageFilter
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.colors as mcolors
from typing import Tuple, Dict, Any, List

# ── Image dimensions ──────────────────────────────────────────────────────────
W, H = 480, 360
THUMB_W, THUMB_H = 240, 180


# ══════════════════════════════════════════════════════════════════════════════
# LEVEL 2 FRACTALS — Mandelbrot & Julia (coordinate-based auth)
# ══════════════════════════════════════════════════════════════════════════════

def render_mandelbrot(width=W, height=H, max_iter=150,
                       cx=-0.5, cy=0.0, zoom=1.0,
                       colormap='inferno') -> bytes:
    """Render Mandelbrot set as PNG bytes. Returns clickable image."""
    x = np.linspace(cx - 1.5/zoom, cx + 1.5/zoom, width)
    y = np.linspace(cy - 1.0/zoom, cy + 1.0/zoom, height)
    C = x[np.newaxis, :] + 1j * y[:, np.newaxis]
    Z = np.zeros_like(C)
    M = np.zeros(C.shape, dtype=float)

    for i in range(max_iter):
        mask = np.abs(Z) <= 2
        Z[mask] = Z[mask]**2 + C[mask]
        M[mask] += 1

    # Smooth colouring
    with np.errstate(invalid='ignore', divide='ignore'):
        smooth = M - np.log2(np.log2(np.abs(Z) + 1e-10) + 1e-10)
    smooth = np.clip(smooth / max_iter, 0, 1)

    fig, ax = plt.subplots(figsize=(width/100, height/100), dpi=100)
    ax.imshow(smooth, extent=[x[0], x[-1], y[0], y[-1]],
              cmap=colormap, origin='lower', aspect='auto', interpolation='bilinear')
    ax.axis('off')
    fig.tight_layout(pad=0)
    buf = io.BytesIO()
    fig.savefig(buf, format='png', bbox_inches='tight', pad_inches=0, dpi=100)
    plt.close(fig)
    buf.seek(0)
    return buf.read()


def render_julia(c_real=-0.7269, c_imag=0.1889,
                  width=W, height=H, max_iter=150,
                  colormap='plasma') -> bytes:
    """Render Julia set for given c parameter."""
    x = np.linspace(-1.8, 1.8, width)
    y = np.linspace(-1.2, 1.2, height)
    Z = x[np.newaxis, :] + 1j * y[:, np.newaxis]
    C = complex(c_real, c_imag)
    M = np.zeros(Z.shape, dtype=float)

    for i in range(max_iter):
        mask = np.abs(Z) <= 2
        Z[mask] = Z[mask]**2 + C
        M[mask] += 1

    with np.errstate(invalid='ignore', divide='ignore'):
        smooth = M - np.log2(np.log2(np.abs(Z) + 1e-10) + 1e-10)
    smooth = np.clip(smooth / max_iter, 0, 1)

    fig, ax = plt.subplots(figsize=(width/100, height/100), dpi=100)
    ax.imshow(smooth, extent=[-1.8, 1.8, -1.2, 1.2],
              cmap=colormap, origin='lower', aspect='auto', interpolation='bilinear')
    ax.axis('off')
    fig.tight_layout(pad=0)
    buf = io.BytesIO()
    fig.savefig(buf, format='png', bbox_inches='tight', pad_inches=0, dpi=100)
    plt.close(fig)
    buf.seek(0)
    return buf.read()


def pixel_to_complex_mandelbrot(px: int, py: int, width=W, height=H,
                                  cx=-0.5, cy=0.0, zoom=1.0) -> Tuple[float, float]:
    """Convert pixel click (px, py) → complex coordinate (real, imag)."""
    real = cx - 1.5/zoom + (px / width) * (3.0/zoom)
    imag = cy + 1.0/zoom - (py / height) * (2.0/zoom)
    return round(real, 8), round(imag, 8)


def pixel_to_complex_julia(px: int, py: int, width=W, height=H) -> Tuple[float, float]:
    """Convert pixel click → Julia set coordinate."""
    real = -1.8 + (px / width) * 3.6
    imag = 1.2 - (py / height) * 2.4
    return round(real, 8), round(imag, 8)


# ══════════════════════════════════════════════════════════════════════════════
# LEVEL 3 FRACTALS — Barnsley Fern & Fractal Flames (behavioral canvas)
# ══════════════════════════════════════════════════════════════════════════════

def render_barnsley_fern(width=W, height=H, n_points=150000) -> bytes:
    """
    Barnsley Fern IFS fractal.
    Used as the behavioural interaction canvas — user traces the fern.
    """
    x, y = 0.0, 0.0
    xs, ys = [], []

    for _ in range(n_points):
        r = random.random()
        if r < 0.01:
            x, y = 0, 0.16 * y
        elif r < 0.86:
            x, y = 0.85*x + 0.04*y, -0.04*x + 0.85*y + 1.6
        elif r < 0.93:
            x, y = 0.20*x - 0.26*y,  0.23*x + 0.22*y + 1.6
        else:
            x, y = -0.15*x + 0.28*y, 0.26*x + 0.24*y + 0.44
        xs.append(x)
        ys.append(y)

    fig, ax = plt.subplots(figsize=(width/100, height/100), dpi=100,
                            facecolor='#0a0a0a')
    ax.set_facecolor('#0a0a0a')
    ax.scatter(xs, ys, s=0.05, c=ys, cmap='Greens', alpha=0.6, linewidths=0)
    ax.set_xlim(-3, 3); ax.set_ylim(0, 10)
    ax.axis('off')
    fig.tight_layout(pad=0)
    buf = io.BytesIO()
    fig.savefig(buf, format='png', bbox_inches='tight', pad_inches=0, dpi=100,
                facecolor='#0a0a0a')
    plt.close(fig)
    buf.seek(0)
    return buf.read()


def render_fractal_flame(width=W, height=H, seed=42) -> bytes:
    """
    Simplified fractal flame using random affine IFS.
    Used for Level 3 behavioural tracing pattern.
    """
    rng = np.random.RandomState(seed)
    n = 200000
    x, y = 0.0, 0.0
    xs, ys, cs = [], [], []

    # Random affine transforms (flame functions)
    transforms = []
    for _ in range(4):
        a, b, c_ = rng.uniform(-1, 1, 3)
        d, e, f  = rng.uniform(-1, 1, 3)
        transforms.append((a, b, c_, d, e, f))

    for i in range(n):
        t = transforms[rng.randint(4)]
        a, b, c_, d, e, f = t
        # Sinusoidal variation (flame function V1)
        r = math.sqrt(x*x + y*y) + 1e-9
        theta = math.atan2(y, x)
        x2 = math.sin(a*x + b*y + c_)
        y2 = math.sin(d*x + e*y + f)
        x, y = x2 * 0.6, y2 * 0.6
        if i > 20:
            xs.append(x); ys.append(y)
            cs.append(theta / math.pi)

    fig, ax = plt.subplots(figsize=(width/100, height/100), dpi=100,
                            facecolor='#050510')
    ax.set_facecolor('#050510')
    ax.scatter(xs, ys, s=0.03, c=cs, cmap='twilight_shifted', alpha=0.5, linewidths=0)
    ax.set_xlim(-1.2, 1.2); ax.set_ylim(-1.2, 1.2)
    ax.axis('off')
    fig.tight_layout(pad=0)
    buf = io.BytesIO()
    fig.savefig(buf, format='png', bbox_inches='tight', pad_inches=0, dpi=100,
                facecolor='#050510')
    plt.close(fig)
    buf.seek(0)
    return buf.read()


# ══════════════════════════════════════════════════════════════════════════════
# LEVEL 4 FRACTALS — Julia (modified) & Random (risk display)
# ══════════════════════════════════════════════════════════════════════════════

def render_risk_fractal(risk_level: str, width=W, height=H) -> bytes:
    """
    Generates a fractal whose visual character reflects the current risk level.
    LOW=calm blues, MEDIUM=warm oranges, HIGH=deep reds, CRITICAL=pulsing crimson.
    """
    colormaps = {'LOW': 'Blues_r', 'MEDIUM': 'YlOrBr',
                 'HIGH': 'Reds',   'CRITICAL': 'RdPu'}
    c_params   = {'LOW': (-0.4, 0.6), 'MEDIUM': (-0.7, 0.27),
                  'HIGH': (-0.835, -0.232), 'CRITICAL': (-0.7269, 0.1889)}
    cmap   = colormaps.get(risk_level, 'Blues_r')
    c_r, c_i = c_params.get(risk_level, (-0.4, 0.6))
    return render_julia(c_r, c_i, width, height, max_iter=120, colormap=cmap)


# ══════════════════════════════════════════════════════════════════════════════
# LEVEL 5 FRACTALS — Sierpinski Triangle & IFS
# ══════════════════════════════════════════════════════════════════════════════

def render_sierpinski(width=W, height=H, depth=7) -> bytes:
    """
    Sierpinski Triangle rendered via chaos game — used for Level 5 deep traversal.
    """
    vertices = np.array([[0.0, 0.0], [1.0, 0.0], [0.5, math.sqrt(3)/2]])
    n = 80000
    x, y = 0.5, 0.3
    xs, ys, cs = [], [], []
    for _ in range(n):
        v = random.randint(0, 2)
        x = (x + vertices[v, 0]) / 2
        y = (y + vertices[v, 1]) / 2
        xs.append(x); ys.append(y); cs.append(v / 2)

    fig, ax = plt.subplots(figsize=(width/100, height/100), dpi=100,
                            facecolor='#080818')
    ax.set_facecolor('#080818')
    ax.scatter(xs, ys, s=0.04, c=cs, cmap='cool', alpha=0.8, linewidths=0)
    ax.set_xlim(0, 1); ax.set_ylim(0, math.sqrt(3)/2 + 0.05)
    ax.axis('off')
    fig.tight_layout(pad=0)
    buf = io.BytesIO()
    fig.savefig(buf, format='png', bbox_inches='tight', pad_inches=0, dpi=100,
                facecolor='#080818')
    plt.close(fig)
    buf.seek(0)
    return buf.read()


def render_ifs_tree(width=W, height=H, seed=7) -> bytes:
    """IFS fractal tree — used alongside Sierpinski for Level 5."""
    rng = np.random.RandomState(seed)
    n = 100000
    x, y = 0.0, 0.0
    xs, ys, cs = [], [], []
    for _ in range(n):
        r = rng.random()
        if r < 0.05:
            nx, ny = 0.0, 0.16*y
        elif r < 0.5:
            nx = 0.85*x + 0.04*y
            ny = -0.04*x + 0.85*y + 1.6
        elif r < 0.75:
            nx = 0.20*x - 0.26*y
            ny =  0.23*x + 0.22*y + 1.6
        else:
            nx = -0.15*x + 0.28*y
            ny =  0.26*x + 0.24*y + 0.44
        x, y = nx, ny
        xs.append(x); ys.append(y); cs.append(y / 10)

    fig, ax = plt.subplots(figsize=(width/100, height/100), dpi=100,
                            facecolor='#060612')
    ax.set_facecolor('#060612')
    ax.scatter(xs, ys, s=0.04, c=cs, cmap='YlGn', alpha=0.7, linewidths=0)
    ax.set_xlim(-3, 3); ax.set_ylim(0, 10)
    ax.axis('off')
    fig.tight_layout(pad=0)
    buf = io.BytesIO()
    fig.savefig(buf, format='png', bbox_inches='tight', pad_inches=0, dpi=100,
                facecolor='#060612')
    plt.close(fig)
    buf.seek(0)
    return buf.read()


# ══════════════════════════════════════════════════════════════════════════════
# COORDINATE → SIGNATURE
# ══════════════════════════════════════════════════════════════════════════════

def compute_escape_time(real: float, imag: float, max_iter: int,
                         fractal_type: str) -> Dict[str, Any]:
    """Compute escape-time for a clicked coordinate."""
    if fractal_type == 'julia':
        c = complex(-0.7269, 0.1889)
        z = complex(real, imag)
    else:
        c = complex(real, imag)
        z = complex(0, 0)

    for n in range(max_iter):
        if abs(z) > 2.0:
            smooth = n - math.log2(math.log2(abs(z))) if abs(z) > 0 else n
            return {'escaped': True, 'escape_iter': n,
                    'smooth': round(smooth, 6), 'magnitude': round(abs(z), 8)}
        z = z * z + c
    return {'escaped': False, 'escape_iter': max_iter,
            'smooth': float(max_iter), 'magnitude': round(abs(z), 8)}


def sample_neighbourhood(real: float, imag: float, max_iter: int,
                           fractal_type: str, delta=1e-4) -> List[float]:
    """9-point neighbourhood sampling for high-entropy signature."""
    offsets = [(0,0),(1,0),(-1,0),(0,1),(0,-1),(1,1),(-1,-1),(1,-1),(-1,1)]
    return [compute_escape_time(real+dr*delta, imag+di*delta, max_iter, fractal_type)['smooth']
            for dr, di in offsets]


def coords_to_signature(real: float, imag: float, max_iter: int,
                          fractal_type: str, user_salt: str) -> str:
    """
    Convert clicked coordinates → authentication signature hash.
    Uses PBKDF2 so raw coordinates are never stored.
    """
    import hashlib
    neighbourhood = sample_neighbourhood(real, imag, max_iter, fractal_type)
    result        = compute_escape_time(real, imag, max_iter, fractal_type)

    canonical = (f"{fractal_type}|{real:.8f}|{imag:.8f}|{max_iter}|"
                 f"{result['escape_iter']}|{result['smooth']:.6f}|"
                 f"{'_'.join(f'{v:.4f}' for v in neighbourhood)}")

    key = hashlib.pbkdf2_hmac('sha256', canonical.encode(),
                               user_salt.encode(), 100_000, dklen=32)
    return key.hex()


def generate_click_preview(real: float, imag: float, fractal_type: str,
                             max_iter=100) -> Dict:
    """Return metadata about a clicked point for UI feedback."""
    result = compute_escape_time(real, imag, max_iter, fractal_type)
    nbhd   = sample_neighbourhood(real, imag, max_iter, fractal_type)
    entropy = float(np.std(nbhd) / (np.mean(nbhd) + 1e-9))
    return {
        'real': real, 'imag': imag,
        'escape_iter': result['escape_iter'],
        'smooth': result['smooth'],
        'entropy': round(min(1.0, entropy * 2), 3),
        'quality': 'High' if entropy > 0.3 else 'Medium' if entropy > 0.1 else 'Low',
    }
