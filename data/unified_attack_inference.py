"""
Unified Attack Detection System
Combines DoS detection and brute force detection in a single inference pipeline
"""

import pandas as pd
import numpy as np
import joblib
import requests
import time
import threading
from collections import defaultdict, deque
from scapy.all import sniff, IP, TCP, UDP, ICMP
import json
import os
import sys

# Add the dos_detection directory to the path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'dos_detection'))
from dos_feature_extractor import DoSFeatureExtractor

# Configuration
DJANGO_API_URL = "http://127.0.0.1:8000/anomly/api/alerts/create/"
FLOW_TIMEOUT = 30  # seconds
CHECK_INTERVAL = 5  # seconds
TOP_K = 3

# Global variables
flows = {}
flows_lock = threading.Lock()
dos_extractor = DoSFeatureExtractor(time_window=30)  # 30-second windows for DoS detection

# Load models
def load_models():
    """Load both brute force and DoS detection models"""
    models = {}
    
    try:
        # Load brute force model (existing)
        bf_model_path = os.path.join(os.path.dirname(__file__), 'model.pkl')
        if os.path.exists(bf_model_path):
            models['brute_force'] = joblib.load(bf_model_path)
            print("Loaded brute force detection model")
        
        # Load feature columns for brute force
        bf_features_path = os.path.join(os.path.dirname(__file__), 'feature_columns.pkl')
        if os.path.exists(bf_features_path):
            models['brute_force_features'] = joblib.load(bf_features_path)
            print("Loaded brute force feature columns")
    except Exception as e:
        print(f"Error loading brute force model: {e}")
    
    try:
        # Load DoS models
        dos_models_dir = os.path.join(os.path.dirname(__file__), '..', 'dos_detection', 'models')
        
        # Random Forest DoS model
        rf_path = os.path.join(dos_models_dir, 'dos_random_forest_model.pkl')
        if os.path.exists(rf_path):
            models['dos_rf'] = joblib.load(rf_path)
            print("Loaded DoS Random Forest model")
        
        # Gradient Boosting DoS model
        gb_path = os.path.join(dos_models_dir, 'dos_gradient_boosting_model.pkl')
        if os.path.exists(gb_path):
            models['dos_gb'] = joblib.load(gb_path)
            print("Loaded DoS Gradient Boosting model")
        
        # DoS label encoder
        dos_encoder_path = os.path.join(dos_models_dir, 'dos_label_encoder.pkl')
        if os.path.exists(dos_encoder_path):
            models['dos_encoder'] = joblib.load(dos_encoder_path)
            print("Loaded DoS label encoder")
        
        # DoS feature columns
        dos_features_path = os.path.join(dos_models_dir, 'dos_feature_columns.pkl')
        if os.path.exists(dos_features_path):
            models['dos_features'] = joblib.load(dos_features_path)
            print("Loaded DoS feature columns")
            
    except Exception as e:
        print(f"Error loading DoS models: {e}")
    
    return models

# Load all models at startup
models = load_models()

def bucket_port(port):
    """Bucket ports for brute force detection"""
    if port < 1024:
        return 'system'
    elif port < 49152:
        return 'registered'
    else:
        return 'dynamic'

def flow_stats_to_feature_row(st):
    """Convert flow stats to brute force detection features"""
    if 'brute_force_features' not in models:
        return None
        
    duration = max(0.0, st['last_time'] - st['start_time'])
    total_fwd_packets = st['total_fwd_packets']
    total_bwd_packets = st['total_bwd_packets']
    total_fwd_bytes = st['total_fwd_bytes']
    total_bwd_bytes = st['total_bwd_bytes']
    avg_pkt_size = float(np.mean(st['pkt_sizes'])) if st['pkt_sizes'] else 0.0
    
    base = {
        'duration': duration,
        'total_fwd_packets': total_fwd_packets,
        'total_bwd_packets': total_bwd_packets,
        'total_fwd_bytes': total_fwd_bytes,
        'total_bwd_bytes': total_bwd_bytes,
        'avg_packet_size': avg_pkt_size,
        'protocol': st['proto'],
        'src_port': st['sport'],
        'dst_port': st['dport'],
    }

    df = pd.DataFrame([base])
    df['src_port_bucket'] = df['src_port'].apply(bucket_port)
    df['dst_port_bucket'] = df['dst_port'].apply(bucket_port)
    df = pd.get_dummies(df, columns=['protocol','src_port_bucket','dst_port_bucket'], drop_first=True)

    # Ensure all model feature columns exist
    feature_columns = models['brute_force_features']
    for c in feature_columns:
        if c not in df.columns:
            df[c] = 0
    df = df[feature_columns]

    return df

def extract_dos_features_from_flow(flow_stats):
    """Extract DoS features from flow statistics"""
    try:
        duration = max(0.001, flow_stats['last_time'] - flow_stats['start_time'])
        total_packets = flow_stats['total_fwd_packets'] + flow_stats['total_bwd_packets']
        total_bytes = flow_stats['total_fwd_bytes'] + flow_stats['total_bwd_bytes']
        
        # Create DoS features similar to the training data
        features = {
            'Flow Byts/s': total_bytes / duration,
            'Flow Pkts/s': total_packets / duration,
            'Fwd Pkts/s': flow_stats['total_fwd_packets'] / duration,
            'Bwd Pkts/s': flow_stats['total_bwd_packets'] / duration,
            'Tot Fwd Pkts': flow_stats['total_fwd_packets'],
            'Tot Bwd Pkts': flow_stats['total_bwd_packets'],
            'TotLen Fwd Pkts': flow_stats['total_fwd_bytes'],
            'TotLen Bwd Pkts': flow_stats['total_bwd_bytes'],
            'Flow Duration': duration * 1000000,  # Convert to microseconds
            'Pkt Len Mean': np.mean(flow_stats['pkt_sizes']) if flow_stats['pkt_sizes'] else 0,
            'Pkt Len Std': np.std(flow_stats['pkt_sizes']) if len(flow_stats['pkt_sizes']) > 1 else 0,
            'Pkt Len Var': np.var(flow_stats['pkt_sizes']) if len(flow_stats['pkt_sizes']) > 1 else 0,
            'Flow IAT Mean': duration / max(total_packets, 1),
            'Flow IAT Std': 0,  # Simplified
            'Flow IAT Max': duration,
            'Flow IAT Min': 0,
            'Fwd IAT Mean': duration / max(flow_stats['total_fwd_packets'], 1),
            'Fwd IAT Std': 0,
            'Bwd IAT Mean': duration / max(flow_stats['total_bwd_packets'], 1),
            'Bwd IAT Std': 0,
            'SYN Flag Cnt': flow_stats.get('syn_count', 0),
            'ACK Flag Cnt': flow_stats.get('ack_count', 0),
            'FIN Flag Cnt': flow_stats.get('fin_count', 0),
            'RST Flag Cnt': flow_stats.get('rst_count', 0),
            'PSH Flag Cnt': flow_stats.get('psh_count', 0),
            'URG Flag Cnt': flow_stats.get('urg_count', 0),
            'Fwd Pkt Len Max': max(flow_stats['pkt_sizes']) if flow_stats['pkt_sizes'] else 0,
            'Fwd Pkt Len Min': min(flow_stats['pkt_sizes']) if flow_stats['pkt_sizes'] else 0,
            'Fwd Pkt Len Mean': np.mean(flow_stats['pkt_sizes']) if flow_stats['pkt_sizes'] else 0,
            'Fwd Pkt Len Std': np.std(flow_stats['pkt_sizes']) if len(flow_stats['pkt_sizes']) > 1 else 0,
            'Bwd Pkt Len Max': 0,  # Simplified - would need separate tracking
            'Bwd Pkt Len Min': 0,
            'Bwd Pkt Len Mean': 0,
            'Bwd Pkt Len Std': 0,
            'Pkt Size Avg': np.mean(flow_stats['pkt_sizes']) if flow_stats['pkt_sizes'] else 0,
            'Down/Up Ratio': flow_stats['total_bwd_bytes'] / max(flow_stats['total_fwd_bytes'], 1),
            'Init Fwd Win Byts': 0,  # Would need TCP window tracking
            'Init Bwd Win Byts': 0,
            'Fwd Act Data Pkts': flow_stats['total_fwd_packets'],
            'Active Mean': duration / 2,  # Simplified
            'Active Std': 0,
            'Idle Mean': 0,
            'Idle Std': 0,
        }
        
        # Add engineered DoS features
        features.update({
            'Packets_Per_Second': features['Flow Pkts/s'],
            'Bytes_Per_Second': features['Flow Byts/s'],
            'Fwd_Packets_Per_Second': features['Fwd Pkts/s'],
            'Bwd_Packets_Per_Second': features['Bwd Pkts/s'],
            'TCP_Flag_Ratio': (features['SYN Flag Cnt'] + features['ACK Flag Cnt'] + 
                             features['FIN Flag Cnt'] + features['RST Flag Cnt']) / max(total_packets, 1),
            'SYN_Flood_Indicator': features['SYN Flag Cnt'] / max(features['ACK Flag Cnt'], 1),
            'RST_Ratio': features['RST Flag Cnt'] / max(total_packets, 1),
            'Avg_Packet_Size': features['Pkt Size Avg'],
            'Packet_Size_Variance': features['Pkt Len Var'],
            'Small_Packet_Indicator': 1 if features['Pkt Len Mean'] < 100 else 0,
            'Flow_Duration_Seconds': duration,
            'Packets_Per_Flow': total_packets,
            'Bytes_Per_Flow': total_bytes,
            'Fwd_Bwd_Packet_Ratio': flow_stats['total_fwd_packets'] / max(flow_stats['total_bwd_packets'], 1),
            'Fwd_Bwd_Bytes_Ratio': flow_stats['total_fwd_bytes'] / max(flow_stats['total_bwd_bytes'], 1),
            'Flow_IAT_Variance': 0,
            'Fwd_IAT_Variance': 0,
            'Bwd_IAT_Variance': 0,
            'Connection_Success_Rate': features['ACK Flag Cnt'] / max(features['SYN Flag Cnt'], 1),
            'Connection_Termination_Rate': features['FIN Flag Cnt'] / max(total_packets, 1),
            'Bulk_Transfer_Indicator': 0,
            'Window_Size_Ratio': 1,
            'Active_Time_Ratio': 0.5,
            'Idle_Time_Ratio': 0.5,
        })
        
        return features
        
    except Exception as e:
        print(f"Error extracting DoS features: {e}")
        return None

def predict_brute_force(flow_stats):
    """Predict brute force attacks using the existing model"""
    if 'brute_force' not in models:
        return "Unknown", 0.5, []
    
    try:
        dfrow = flow_stats_to_feature_row(flow_stats)
        if dfrow is None:
            return "Unknown", 0.5, []
        
        model = models['brute_force']
        pred_proba = model.predict_proba(dfrow)[0]
        pred_class_idx = np.argmax(pred_proba)
        pred_prob = pred_proba[pred_class_idx]
        
        # Get class names (assuming they match your training)
        class_names = ['Benign', 'FTP-BruteForce', 'SSH-BruteForce']  # Adjust based on your model
        pred_name = class_names[pred_class_idx] if pred_class_idx < len(class_names) else "Unknown"
        
        # Get top predictions
        top_indices = np.argsort(pred_proba)[::-1][:TOP_K]
        topk = [(class_names[i] if i < len(class_names) else f"Class_{i}", pred_proba[i]) 
                for i in top_indices]
        
        return pred_name, pred_prob, topk
        
    except Exception as e:
        print(f"Error in brute force prediction: {e}")
        return "Unknown", 0.5, []

def predict_dos_attack(flow_stats):
    """Predict DoS attacks using the trained DoS models"""
    if 'dos_rf' not in models or 'dos_features' not in models:
        return "Unknown", 0.5, []
    
    try:
        # Extract DoS features
        dos_features_dict = extract_dos_features_from_flow(flow_stats)
        if dos_features_dict is None:
            return "Unknown", 0.5, []
        
        # Create DataFrame with DoS features
        df = pd.DataFrame([dos_features_dict])
        
        # Handle infinite and NaN values
        df = df.replace([np.inf, -np.inf], np.nan)
        df = df.fillna(0)
        
        # Select only the features used in training
        feature_columns = models['dos_features']
        available_features = [f for f in feature_columns if f in df.columns]
        
        # Add missing features as zeros
        for f in feature_columns:
            if f not in df.columns:
                df[f] = 0
        
        # Select features in the correct order
        X = df[feature_columns]
        
        # Ensemble prediction using both DoS models
        predictions = []
        
        # Random Forest prediction
        if 'dos_rf' in models:
            rf_pred_proba = models['dos_rf'].predict_proba(X)[0]
            predictions.append(rf_pred_proba)
        
        # Gradient Boosting prediction
        if 'dos_gb' in models:
            gb_pred_proba = models['dos_gb'].predict_proba(X)[0]
            predictions.append(gb_pred_proba)
        
        # Average the predictions
        if predictions:
            avg_pred_proba = np.mean(predictions, axis=0)
            pred_class_idx = np.argmax(avg_pred_proba)
            pred_prob = avg_pred_proba[pred_class_idx]
            
            # Get class name
            if 'dos_encoder' in models:
                class_names = models['dos_encoder'].classes_
                pred_name = class_names[pred_class_idx] if pred_class_idx < len(class_names) else "Unknown"
            else:
                pred_name = f"DoS_Class_{pred_class_idx}"
            
            # Get top predictions
            top_indices = np.argsort(avg_pred_proba)[::-1][:TOP_K]
            if 'dos_encoder' in models:
                topk = [(class_names[i] if i < len(class_names) else f"Class_{i}", avg_pred_proba[i]) 
                        for i in top_indices]
            else:
                topk = [(f"DoS_Class_{i}", avg_pred_proba[i]) for i in top_indices]
            
            return pred_name, pred_prob, topk
        
        return "Unknown", 0.5, []
        
    except Exception as e:
        print(f"Error in DoS prediction: {e}")
        return "Unknown", 0.5, []

def unified_attack_prediction(flow_stats):
    """Combine both brute force and DoS predictions"""
    # Get predictions from both models
    bf_pred, bf_prob, bf_topk = predict_brute_force(flow_stats)
    dos_pred, dos_prob, dos_topk = predict_dos_attack(flow_stats)
    
    # Determine the final prediction based on confidence and attack type
    final_pred = "Benign"
    final_prob = 0.5
    final_topk = []
    
    # Check for DoS attacks first (usually higher priority)
    if dos_pred != "Unknown" and dos_pred != "Benign" and dos_prob > 0.7:
        final_pred = dos_pred
        final_prob = dos_prob
        final_topk = dos_topk
    # Check for brute force attacks
    elif bf_pred != "Unknown" and bf_pred != "Benign" and bf_prob > 0.7:
        final_pred = bf_pred
        final_prob = bf_prob
        final_topk = bf_topk
    # Use the prediction with higher confidence
    elif dos_prob > bf_prob:
        final_pred = dos_pred if dos_pred != "Unknown" else "Benign"
        final_prob = dos_prob
        final_topk = dos_topk
    else:
        final_pred = bf_pred if bf_pred != "Unknown" else "Benign"
        final_prob = bf_prob
        final_topk = bf_topk
    
    # Combine top predictions from both models
    combined_topk = []
    for pred, prob in bf_topk:
        combined_topk.append((f"BF:{pred}", prob))
    for pred, prob in dos_topk:
        combined_topk.append((f"DoS:{pred}", prob))
    
    # Sort by probability and take top K
    combined_topk.sort(key=lambda x: x[1], reverse=True)
    final_topk = combined_topk[:TOP_K]
    
    return final_pred, final_prob, final_topk

def send_to_django(flow_key, flow_stats, pred_name, pred_prob, topk):
    """Send unified attack prediction to Django API"""
    try:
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
        
        response = requests.post(
            DJANGO_API_URL,
            json=result,
            headers={'Content-Type': 'application/json'},
            timeout=3
        )
        
        if response.status_code == 200:
            print(f"[{time.strftime('%H:%M:%S')}] Unified Detection: {pred_name} ({pred_prob:.3f})")
        else:
            print(f"[{time.strftime('%H:%M:%S')}] Django API error: {response.status_code}")
            
    except Exception as e:
        print(f"[{time.strftime('%H:%M:%S')}] Error sending to Django: {e}")

def packet_handler(packet):
    """Handle captured packets for both DoS and brute force detection"""
    try:
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            proto = packet[IP].proto
            length = len(packet)
            
            # Convert protocol number to name
            proto_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(proto, str(proto))
            
            src_port = dst_port = 0
            flags = ""
            
            if TCP in packet:
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                # Extract TCP flags
                tcp_flags = packet[TCP].flags
                flags = ""
                if tcp_flags & 0x02: flags += "S"  # SYN
                if tcp_flags & 0x10: flags += "A"  # ACK
                if tcp_flags & 0x01: flags += "F"  # FIN
                if tcp_flags & 0x04: flags += "R"  # RST
                if tcp_flags & 0x08: flags += "P"  # PSH
                if tcp_flags & 0x20: flags += "U"  # URG
                
            elif UDP in packet:
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
            
            # Add packet to DoS extractor
            packet_info = {
                'timestamp': time.time(),
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': src_port,
                'dst_port': dst_port,
                'protocol': proto_name,
                'length': length,
                'flags': flags
            }
            
            dos_features = dos_extractor.add_packet(packet_info)
            if dos_features:
                print(f"[{time.strftime('%H:%M:%S')}] DoS analysis window completed")
            
            # Flow tracking for brute force detection
            flow_key = (src_ip, dst_ip, src_port, dst_port, proto_name)
            current_time = time.time()
            
            with flows_lock:
                if flow_key not in flows:
                    flows[flow_key] = {
                        'src': src_ip,
                        'dst': dst_ip,
                        'sport': src_port,
                        'dport': dst_port,
                        'proto': proto_name,
                        'start_time': current_time,
                        'last_time': current_time,
                        'total_fwd_packets': 0,
                        'total_bwd_packets': 0,
                        'total_fwd_bytes': 0,
                        'total_bwd_bytes': 0,
                        'pkt_sizes': [],
                        'syn_count': 0,
                        'ack_count': 0,
                        'fin_count': 0,
                        'rst_count': 0,
                        'psh_count': 0,
                        'urg_count': 0,
                    }
                
                flow = flows[flow_key]
                flow['last_time'] = current_time
                flow['total_fwd_packets'] += 1
                flow['total_fwd_bytes'] += length
                flow['pkt_sizes'].append(length)
                
                # Count TCP flags
                if 'S' in flags: flow['syn_count'] += 1
                if 'A' in flags: flow['ack_count'] += 1
                if 'F' in flags: flow['fin_count'] += 1
                if 'R' in flags: flow['rst_count'] += 1
                if 'P' in flags: flow['psh_count'] += 1
                if 'U' in flags: flow['urg_count'] += 1
                
    except Exception as e:
        print(f"Error processing packet: {e}")

def worker_loop():
    """Background thread for processing expired flows"""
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
                # Use unified attack prediction
                pred_name, pred_prob, topk = unified_attack_prediction(st)
                
                print(f"[{time.strftime('%H:%M:%S')}] Flow {k} -> {pred_name} (prob={pred_prob:.3f})")
                
                # Send to Django API
                send_to_django(k, st, pred_name, pred_prob, topk)
                
            except Exception as e:
                print(f"Error processing flow: {e}")
        
        time.sleep(CHECK_INTERVAL)

def main():
    """Main function to start unified attack detection"""
    print("Starting Unified Attack Detection System")
    print("=" * 50)
    print("Detecting: Brute Force + DoS Attacks")
    print("Models loaded:")
    for model_name in models.keys():
        print(f"  - {model_name}")
    print("=" * 50)
    
    # Start background worker
    worker_thread = threading.Thread(target=worker_loop, daemon=True)
    worker_thread.start()
    
    # Start packet capture
    print("Starting packet capture...")
    try:
        sniff(prn=packet_handler, store=0)
    except KeyboardInterrupt:
        print("\nStopping unified attack detection...")
    except Exception as e:
        print(f"Error in packet capture: {e}")

if __name__ == "__main__":
    main()
