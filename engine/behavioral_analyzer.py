"""
engine/behavioral_analyzer.py
Extracts behavioral features from mouse/touch interaction data.
Trains IsolationForest model per user. Used at Level 3.
"""

import json
import math
import numpy as np
import pickle
import base64
from typing import List, Dict, Any, Tuple, Optional

try:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    SKLEARN_OK = True
except ImportError:
    SKLEARN_OK = False


# ── Feature extraction from mouse/touch events ──────────────────────────────

def extract_features(events: List[Dict]) -> np.ndarray:
    """
    Extract 12 behavioral features from mouse/touch event stream.
    
    Event format: [{x, y, t, type}]  (type: move/click/touch)
    
    Features:
      [0]  total_duration        seconds from first to last event
      [1]  mean_speed            avg pixels/second
      [2]  std_speed             speed variability
      [3]  mean_acceleration     avg speed change
      [4]  std_acceleration      acceleration variability
      [5]  path_length           total pixels traveled
      [6]  straightness          (direct_dist / path_length)
      [7]  mean_curvature        average direction change (radians)
      [8]  click_count           number of click events
      [9]  mean_click_interval   avg time between clicks (s)
      [10] idle_fraction         fraction of time with no movement
      [11] jitter                mean short-range oscillation
    """
    if len(events) < 3:
        return np.zeros(12)

    events = sorted(events, key=lambda e: e['t'])
    xs = [e['x'] for e in events]
    ys = [e['y'] for e in events]
    ts = [e['t'] / 1000.0 for e in events]  # ms → s

    total_duration = ts[-1] - ts[0] if ts[-1] != ts[0] else 1.0

    # Speeds between consecutive points
    speeds = []
    dists  = []
    for i in range(1, len(events)):
        dx = xs[i] - xs[i-1]
        dy = ys[i] - ys[i-1]
        dt = ts[i]  - ts[i-1] + 1e-6
        d  = math.sqrt(dx**2 + dy**2)
        speeds.append(d / dt)
        dists.append(d)

    speeds = np.array(speeds)
    dists  = np.array(dists)

    # Accelerations
    accels = np.abs(np.diff(speeds)) if len(speeds) > 1 else np.array([0.0])

    # Path metrics
    path_length = float(np.sum(dists))
    direct_dist = math.sqrt((xs[-1]-xs[0])**2 + (ys[-1]-ys[0])**2) + 1e-6
    straightness = min(1.0, direct_dist / (path_length + 1e-6))

    # Curvature (direction changes)
    angles = []
    for i in range(1, len(events)-1):
        dx1, dy1 = xs[i]-xs[i-1], ys[i]-ys[i-1]
        dx2, dy2 = xs[i+1]-xs[i], ys[i+1]-ys[i]
        if dx1 == dy1 == 0 or dx2 == dy2 == 0:
            continue
        cos_a = (dx1*dx2 + dy1*dy2) / (math.sqrt(dx1**2+dy1**2) * math.sqrt(dx2**2+dy2**2) + 1e-9)
        angles.append(math.acos(max(-1, min(1, cos_a))))
    mean_curv = float(np.mean(angles)) if angles else 0.0

    # Click events
    clicks = [e for e in events if e.get('type') in ('click', 'touchend', 'mousedown')]
    click_ts = [e['t']/1000 for e in clicks]
    click_intervals = np.diff(click_ts) if len(click_ts) > 1 else np.array([0.5])
    mean_ci = float(np.mean(click_intervals))

    # Idle fraction (dt > 0.5s = idle)
    idle_time = sum(ts[i]-ts[i-1] for i in range(1, len(ts)) if ts[i]-ts[i-1] > 0.5)
    idle_frac = min(1.0, idle_time / total_duration)

    # Jitter (micro-movements < 3px)
    jitter = float(np.mean(dists[dists < 3])) if np.any(dists < 3) else 0.0

    return np.array([
        total_duration,
        float(np.mean(speeds)),
        float(np.std(speeds)),
        float(np.mean(accels)),
        float(np.std(accels)),
        path_length,
        straightness,
        mean_curv,
        float(len(clicks)),
        mean_ci,
        idle_frac,
        jitter,
    ], dtype=np.float64)


# ── Model ────────────────────────────────────────────────────────────────────

class BehavioralModel:
    MIN_SAMPLES = 2

    def __init__(self):
        self.samples: List[np.ndarray] = []
        self.model   = None
        self.scaler  = None
        self.trained = False
        self.baseline_mean = None
        self.baseline_std  = None

    def add_sample(self, features: np.ndarray):
        self.samples.append(features)

    def train(self) -> bool:
        if len(self.samples) < self.MIN_SAMPLES:
            self._baseline()
            return False
        X = np.array(self.samples)
        self._baseline()
        if SKLEARN_OK:
            self.scaler = StandardScaler()
            Xs = self.scaler.fit_transform(X)
            self.model = IsolationForest(n_estimators=100, contamination=0.05,
                                          random_state=42)
            self.model.fit(Xs)
            self.trained = True
        return self.trained

    def _baseline(self):
        if self.samples:
            X = np.array(self.samples)
            self.baseline_mean = np.mean(X, axis=0)
            self.baseline_std  = np.std(X, axis=0) + 1e-9

    def score(self, features: np.ndarray) -> Tuple[float, str]:
        """Returns (score 0-1, label). 1.0 = normal behaviour."""
        if self.trained and self.model and SKLEARN_OK:
            Xs = self.scaler.transform(features.reshape(1, -1))
            raw = self.model.decision_function(Xs)[0]
            s   = float(np.clip((raw + 0.5) / 1.0, 0, 1))
            return s, 'NORMAL' if s >= 0.35 else 'ANOMALY'
        if self.baseline_mean is not None:
            z   = np.abs((features - self.baseline_mean) / self.baseline_std)
            s   = float(np.clip(1.0 - np.mean(z) / 3.0, 0, 1))
            return s, 'NORMAL' if s >= 0.35 else 'ANOMALY'
        return 0.6, 'INSUFFICIENT_DATA'

    def to_json(self) -> str:
        payload = {
            'trained': self.trained,
            'samples': [s.tolist() for s in self.samples],
            'baseline_mean': self.baseline_mean.tolist() if self.baseline_mean is not None else None,
            'baseline_std':  self.baseline_std.tolist()  if self.baseline_std  is not None else None,
        }
        if self.trained and self.model and SKLEARN_OK:
            payload['model_b64']  = base64.b64encode(pickle.dumps(self.model)).decode()
            payload['scaler_b64'] = base64.b64encode(pickle.dumps(self.scaler)).decode()
        return json.dumps(payload)

    @classmethod
    def from_json(cls, s: str) -> 'BehavioralModel':
        bm = cls()
        d  = json.loads(s)
        bm.trained  = d.get('trained', False)
        bm.samples  = [np.array(x) for x in d.get('samples', [])]
        if d.get('baseline_mean'):
            bm.baseline_mean = np.array(d['baseline_mean'])
        if d.get('baseline_std'):
            bm.baseline_std  = np.array(d['baseline_std'])
        if bm.trained and SKLEARN_OK:
            try:
                bm.model  = pickle.loads(base64.b64decode(d['model_b64']))
                bm.scaler = pickle.loads(base64.b64decode(d['scaler_b64']))
            except Exception:
                bm.trained = False
        return bm


def load_model(user: dict) -> BehavioralModel:
    raw = user.get('behavioral_model')
    if raw:
        try:
            return BehavioralModel.from_json(raw)
        except Exception:
            pass
    return BehavioralModel()
