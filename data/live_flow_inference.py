#!/usr/bin/env python3
"""
live_flow_inference.py

Simple flow-based live inference:
- Sniffs packets with scapy
- Aggregates packets into flows (5-tuple)
- When a flow is idle for FLOW_TIMEOUT seconds, compute features
  and run the saved RandomForest pipeline to predict attack name / benign.
"""

import time
import threading
from collections import Counter
from scapy.all import sniff, IP, TCP, UDP
import pandas as pd
import numpy as np
import joblib
import os
import requests
import json
from datetime import datetime

# CONFIG
MODEL_PATH = os.path.join( "models", "new.pkl")
FLOW_TIMEOUT =5.0   # seconds of inactivity to treat a flow as finished
CHECK_INTERVAL = 1.0  # how often worker checks for expired flows
TOP_K = 3             # show top-k predicted classes

# Django API endpoint
DJANGO_API_URL = "http://localhost:8000/anomly/api/alerts/create/"

# Load model pipeline
print("Loading model:", MODEL_PATH)
pipe = joblib.load(MODEL_PATH)
clf = pipe['model']
scaler = pipe['scaler']
feature_columns = pipe['feature_columns']  # list of expected feature column names
label_encoder = pipe.get('label_encoder', None)

if label_encoder is not None:
    try:
        print("Loaded label encoder. Classes:", list(label_encoder.classes_))
    except Exception:
        print("Loaded label encoder.")
else:
    # if classes are already stored in clf.classes_ and are strings, we'll use them later
    print("No label_encoder found in pipeline; will fallback to clf.classes_ or numeric labels.")

# Active flows storage
# key: (src_ip, dst_ip, src_port, dst_port, proto)
# value: dict of aggregated stats
flows = {}
flows_lock = threading.Lock()

def make_flow_key(pkt):
    """Return a 5-tuple key for a packet or None if not IP."""
    if IP not in pkt:
        return None
    ip = pkt[IP]
    proto = None
    sport = dport = 0
    if pkt.haslayer(TCP):
        proto = 'tcp'
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
    elif pkt.haslayer(UDP):
        proto = 'udp'
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport
    else:
        proto = str(ip.proto)
    return (ip.src, ip.dst, int(sport), int(dport), proto)

def update_flow_with_packet(key, pkt):
    """Update in-memory flow stats with a captured packet."""
    now = time.time()
    size = len(pkt)
    with flows_lock:
        st = flows.get(key)
        if st is None:
            st = {
                'start_time': now,
                'last_time': now,
                'total_fwd_packets': 0,
                'total_bwd_packets': 0,
                'total_fwd_bytes': 0,
                'total_bwd_bytes': 0,
                'pkt_sizes': [],
                'src': key[0],
                'dst': key[1],
                'sport': key[2],
                'dport': key[3],
                'proto': key[4],
                'flags_counter': Counter(),
            }
            flows[key] = st

        # direction: packet from flow.src is forward
        try:
            if pkt[IP].src == st['src']:
                st['total_fwd_packets'] += 1
                st['total_fwd_bytes'] += size
            else:
                st['total_bwd_packets'] += 1
                st['total_bwd_bytes'] += size
        except Exception:
            # in case IP fields are unexpected
            st['total_fwd_packets'] += 1
            st['total_fwd_bytes'] += size

        st['pkt_sizes'].append(size)
        st['last_time'] = now

        # if TCP, count flags (optional)
        if pkt.haslayer(TCP) and hasattr(pkt[TCP], 'flags'):
            st['flags_counter'][str(pkt[TCP].flags)] += 1

def bucket_port(p):
    """Bucket ports the same way training script did."""
    try:
        p = int(p)
    except Exception:
        return "other"
    if p in (80, 443, 22, 21, 23):
        return f"well_{p}"
    if p < 1024:
        return "privileged"
    if p < 49152:
        return "registered"
    return "ephemeral"

def flow_stats_to_feature_row(st):
    """Convert aggregated flow state to a dataframe row matching training features."""
    duration = max(0.0, st['last_time'] - st['start_time'])
    total_fwd_packets = st['total_fwd_packets']
    total_bwd_packets = st['total_bwd_packets']
    total_fwd_bytes = st['total_fwd_bytes']
    total_bwd_bytes = st['total_bwd_bytes']
    avg_pkt_size = float(np.mean(st['pkt_sizes'])) if st['pkt_sizes'] else 0.0
    # basic feature dict - extend as needed to match training
    base = {
        'duration': duration,
        'total_fwd_packets': total_fwd_packets,
        'total_bwd_packets': total_bwd_packets,
        'total_fwd_bytes': total_fwd_bytes,
        'total_bwd_bytes': total_bwd_bytes,
        'avg_packet_size': avg_pkt_size,
        # include raw categorical fields too; training pipeline one-hot-ized these
        'protocol': st['proto'],
        'src_port': st['sport'],
        'dst_port': st['dport'],
    }

    df = pd.DataFrame([base])

    # same preprocessing used in training: create port buckets and one-hot encoding
    df['src_port_bucket'] = df['src_port'].apply(bucket_port)
    df['dst_port_bucket'] = df['dst_port'].apply(bucket_port)

    # one-hot encode protocol & port buckets (drop_first handled in training; here we simply create columns)
    df = pd.get_dummies(df, columns=['protocol','src_port_bucket','dst_port_bucket'], drop_first=True)

    # Ensure all model feature columns exist in the same order
    for c in feature_columns:
        if c not in df.columns:
            df[c] = 0
    df = df[feature_columns]

    return df

# ---------- Label/Probability decoding helpers ----------
def _num_to_label(num):
    """Convert a numeric or string class into a readable label name using label_encoder or clf.classes_."""
    # 1) Use label_encoder if present
    if label_encoder is not None:
        try:
            return str(label_encoder.inverse_transform([int(num)])[0])
        except Exception:
            # fallthrough if inverse_transform fails
            pass

    # 2) If classifier classes_ are strings, prefer them
    try:
        cls_vals = list(clf.classes_)
        # If classes_ are strings and num matches one, return it
        if any(isinstance(x, str) for x in cls_vals):
            # if num equals a class value, return it
            if num in cls_vals:
                return str(num)
            # if num is an index into classes_
            try:
                idx = int(num)
                if 0 <= idx < len(cls_vals):
                    return str(cls_vals[idx])
            except Exception:
                pass
    except Exception:
        pass

    # 3) fallback
    return f"class_{num}"

def _classes_and_probs_from_proba(proba_row):
    """Return list of (label_name, prob) sorted by prob desc for a proba row."""
    classes = list(clf.classes_) if hasattr(clf, "classes_") else list(range(len(proba_row)))
    paired = list(zip(classes, proba_row))
    paired.sort(key=lambda x: x[1], reverse=True)
    return [( _num_to_label(cls), float(prob) ) for cls, prob in paired]

def safe_predict(df_row, top_k=TOP_K):
    """
    Scale and predict; return (pred_label_name, pred_prob, top_k_list).
    - pred_label_name: str (decoded attack/benign name)
    - pred_prob: float (probability of predicted class if available, else None)
    - top_k_list: list of (label_name, prob) tuples for top-k classes
    """
    df_row = df_row.drop(columns=["Timestamp"], errors="ignore")
    
    X = scaler.transform(df_row)
    pred_raw = clf.predict(X)[0]

    pred_name = _num_to_label(pred_raw)
    pred_prob = None
    topk = []

    if hasattr(clf, "predict_proba"):
        try:
            proba = clf.predict_proba(X)[0]  # shape (n_classes,)
            topk_all = _classes_and_probs_from_proba(proba)
            topk = topk_all[:top_k]

            # find probability for the predicted raw class if possible
            classes = list(clf.classes_)
            if pred_raw in classes:
                idx = classes.index(pred_raw)
                pred_prob = float(proba[idx])
            else:
                pred_prob = float(topk[0][1]) if topk else None
        except Exception:
            pred_prob = None
            topk = []
    else:
        # no predict_proba: best-effort confidence
        pred_prob = 1.0
        topk = [(pred_name, pred_prob)]

    return pred_name, pred_prob, topk

def send_to_django(flow_key, flow_stats, pred_name, pred_prob, topk):
    """Send ML prediction result to Django API"""
    try:
        # Create result object for Django
        result = {
            'src_ip': flow_stats['src'],
            'dst_ip': flow_stats['dst'],
            'src_port': flow_stats['sport'],
            'dst_port': flow_stats['dport'],
            'protocol': flow_stats['proto'],
            'predicted_attack': pred_name,
            'confidence': pred_prob or 0.5,
            'top_predictions': topk,
            'duration': flow_stats['last_time'] - flow_stats['start_time'],
            'total_packets': flow_stats['total_fwd_packets'] + flow_stats['total_bwd_packets'],
            'total_bytes': flow_stats['total_fwd_bytes'] + flow_stats['total_bwd_bytes'],
        }
        
        # Send to Django API
        response = requests.post(
            DJANGO_API_URL,
            json=result,
            headers={'Content-Type': 'application/json'},
            timeout=3
        )
        
        if response.status_code == 200:
            print(f"[{time.strftime('%H:%M:%S')}] Sent to Django: {pred_name} ({pred_prob:.3f})")
        else:
            print(f"[{time.strftime('%H:%M:%S')}] Django API error: {response.status_code}")
            
    except Exception as e:
        print(f"[{time.strftime('%H:%M:%S')}] Error sending to Django: {e}")

# ---------- Worker thread ----------
def worker_loop():
    """Background thread: find expired flows and run prediction."""
    while True:
        now = time.time()
        expired = []
        with flows_lock:
            for k, st in list(flows.items()):
                if now - st['last_time'] > FLOW_TIMEOUT:
                    expired.append((k, st))
                    del flows[k]
        for k, st in expired:
            try:
                dfrow = flow_stats_to_feature_row(st)
                pred_name, pred_prob, topk = safe_predict(dfrow, top_k=TOP_K)
                
                # Print to console (for debugging)
                print(f"[{time.strftime('%H:%M:%S')}] Flow {k} -> {pred_name} (prob={pred_prob}) top={topk}")
                
                # Send to Django API
                send_to_django(k, st, pred_name, pred_prob, topk)
                
            except Exception as e:
                print("Error processing flow:", e)
        time.sleep(CHECK_INTERVAL)

def pkt_callback(pkt):
    key = make_flow_key(pkt)
    if key is None:
        return
    update_flow_with_packet(key, pkt)

if __name__ == "__main__":
    # start flow worker thread
    t = threading.Thread(target=worker_loop, daemon=True)
    t.start()
    print("Starting packet sniffing (Ctrl-C to stop). You must run as root/admin.")
    try:
        # Try to sniff on all interfaces (None means all interfaces)
        print("Sniffing on all available interfaces...")
        sniff(iface="Wi-Fi", prn=pkt_callback, store=False)
    except PermissionError:
        print("Permission error: run as Administrator/root or use sudo.")
    except KeyboardInterrupt:
        print("Stopping...")
