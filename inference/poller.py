# ═══════════════════════════════════════════════════════════════════
# CLOUDGUARD v3.0 — PRODUCTION POLLER & L7 INFERENCE ENGINE
# ═══════════════════════════════════════════════════════════════════

import os

# ── EC2 CPU CREDIT PROTECTIONS (Must be set before importing ML libraries) ──
os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["MKL_NUM_THREADS"] = "1"
os.environ["VECLIB_MAXIMUM_THREADS"] = "1"
os.environ["NUMEXPR_NUM_THREADS"] = "1"
os.environ["PYTHONWARNINGS"] = "ignore"  # Muzzles all parallel worker warnings

import io
import time
import math
import hashlib
import warnings
import joblib
import boto3
import requests
import numpy as np
import pandas as pd
import torch
torch.set_num_threads(1)
import torch.nn as nn
from datetime import datetime, timezone

# Suppress scikit-learn version mismatch warnings
warnings.filterwarnings('ignore', category=UserWarning)

# ── CONFIG ────────────────────────────────────────────────────────
LOG_GROUP        = '/cloudguard/flowlogs'
ACCOUNT_ID       = os.environ.get('AWS_ACCOUNT_ID', '')
REGION           = os.environ.get('AWS_REGION', 'eu-central-1')

POLL_INTERVAL    = 1              # seconds between polling loops
CW_DELAY_SEC     = 60             # 1-minute delay buffer for CloudWatch ingestion
STATE_WINDOW_SEC = int(os.environ.get('STATE_WINDOW_SEC', '60'))  # matches the training window
MAX_ROUNDS       = None           # None = run forever
ALERT_ONLY       = False          # False = print every row; True = alerts only
DASHBOARD_URL    = os.environ.get('DASHBOARD_URL', 'http://127.0.0.1:8000/api/alerts/receive/') # Target for Django App

API_KEY          = os.environ.get('CLOUDGUARD_API_KEY', '')
API_HEADERS      = {'X-API-Key': API_KEY} if API_KEY else {}

# PATHS (Relative path works for local testing AND EC2 deployment)
MODEL_DIR        = './cloudguard_v2_models'
TORCH_AVAILABLE  = True
# ─────────────────────────────────────────────────────────────────

# ── PyTorch Helper & Architectures ────────────────────────────────
class MLPAutoencoder(nn.Module):
    def __init__(self, input_dim):
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 64), nn.ReLU(),
            nn.Linear(64, 32), nn.ReLU(),
            nn.Linear(32, 8)
        )
        self.decoder = nn.Sequential(
            nn.Linear(8, 32), nn.ReLU(),
            nn.Linear(32, 64), nn.ReLU(),
            nn.Linear(64, input_dim)
        )

    def forward(self, x):
        latent = self.encoder(x)
        return self.decoder(latent)


class TransformerAutoencoder(nn.Module):
    def __init__(self, input_dim, d_model=32, nhead=4, num_layers=2):
        super().__init__()
        self.input_dim = input_dim
        self.feature_embed = nn.Linear(1, d_model)
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=d_model, nhead=nhead, dim_feedforward=128,
            dropout=0.1, batch_first=True
        )
        self.encoder = nn.TransformerEncoder(encoder_layer, num_layers=num_layers)
        self.decoder = nn.Sequential(
            nn.Linear(d_model, 16), nn.ReLU(),
            nn.Linear(16, 1)
        )

    def forward(self, x):
        x_seq = x.unsqueeze(-1)
        embedded = self.feature_embed(x_seq)
        encoded = self.encoder(embedded)
        decoded = self.decoder(encoded).squeeze(-1)
        return decoded


def autoencoder_errors(model, x_scaled):
    """Calculates MSE reconstruction error for PyTorch autoencoders."""
    model.eval()
    with torch.no_grad():
        x_tensor = torch.tensor(x_scaled, dtype=torch.float32)
        reconstructed = model(x_tensor)
        mse = torch.mean((x_tensor - reconstructed) ** 2, dim=1).numpy()
    return mse


# ── Feature Definitions (Needed for Architecture setup) ───────────
VPC_COLUMNS = [
    'version', 'account-id', 'interface-id', 'srcaddr', 'dstaddr', 
    'srcport', 'dstport', 'protocol', 'packets', 'bytes', 'start', 
    'end', 'action', 'log-status', 'vpc-id', 'subnet-id', 'instance-id', 
    'tcp-flags', 'type', 'pkt-srcaddr', 'pkt-dstaddr', 'region', 
    'az-id', 'sublocation-type', 'sublocation-id', 'pkt-src-aws-service', 
    'pkt-dst-aws-service', 'flow-direction', 'traffic-path', 'ecs-cluster-name', 
    'ecs-cluster-arn', 'ecs-container-instance-id', 'ecs-container-instance-arn', 
    'ecs-service-name', 'ecs-task-definition-arn', 'ecs-task-id', 'ecs-task-arn', 
    'ecs-container-id', 'ecs-second-container-id', 'reject-reason', 'resource-id', 
    'encryption-status'
]

FINAL_FEATURES = [
    'duration', 'packet_rate', 'byte_rate', 'bytes_per_packet',
    'is_accepted', 'is_rejected', 'is_privileged_port', 'is_high_port',
    'is_tcp', 'is_udp', 'is_icmp', 'flag_syn', 'flag_ack', 'flag_rst', 
    'flag_fin', 'flag_psh', 'flag_urg', 'syn_ack_flow', 'syn_only', 
    'src_is_private', 'dst_is_private', 'flows_per_window', 'unique_ports_window', 
    'avg_bytes_window', 'unique_dst_ports_per_src', 'syn_to_ack_ratio_per_src',
    'rejected_ratio_per_src', 'flow_count_per_src_window',
    'short_flow_ratio', 'bytes_per_packet_std_dev', 'abnormal_flags_per_window'
]

# ── Inference Pipeline Class ──────────────────────────────────────
class CloudGuardInferencePipeline:
    def __init__(self, scaler, label_encoder, ensemble_model, zero_day_artifact, detector_models, best_model=None):
        self.scaler = scaler
        self.label_encoder = label_encoder
        self.ensemble = ensemble_model
        self.zero_day_artifact = zero_day_artifact
        self.detector_models = detector_models
        self.best_model = best_model

    def _rank_normalize_one(self, score_value, reference_sorted):
        return float(np.searchsorted(reference_sorted, score_value, side='right') / max(1, len(reference_sorted)))

    def _detector_score_one(self, det_name, x_scaled):
        if det_name == 'OneClassSVM':
            return float(-self.detector_models['one_class_svm'].score_samples(x_scaled)[0])
        if det_name == 'PCA_Reconstruction':
            pca_model = self.detector_models['pca_model']
            x_proj = pca_model.inverse_transform(pca_model.transform(x_scaled))
            return float(np.mean((x_scaled - x_proj) ** 2, axis=1)[0])
        if det_name == 'MLP_Autoencoder' and TORCH_AVAILABLE and self.detector_models.get('mlp_ae') is not None:
            return float(autoencoder_errors(self.detector_models['mlp_ae'], x_scaled)[0])
        if det_name == 'Transformer_Autoencoder' and TORCH_AVAILABLE and self.detector_models.get('transformer_ae') is not None:
            return float(autoencoder_errors(self.detector_models['transformer_ae'], x_scaled)[0])
        if det_name == 'EllipticEnvelope' and self.detector_models.get('elliptic_model') is not None:
            return float(-self.detector_models['elliptic_model'].score_samples(x_scaled)[0])
        return 0.0

    def score_zero_day(self, x_scaled):
        detector_names = self.zero_day_artifact['detector_names']
        stored_weights = self.zero_day_artifact.get('detector_weights', {})
        detector_ranks = []
        weight_list = []
        detector_raw_scores = {}

        for det_name in detector_names:
            raw_score = self._detector_score_one(det_name, x_scaled)
            ref_sorted = self.zero_day_artifact['calibration'][det_name]['cal_scores_sorted']
            rank_score = self._rank_normalize_one(raw_score, ref_sorted)
            detector_raw_scores[det_name] = raw_score
            detector_ranks.append(rank_score)
            weight_list.append(stored_weights.get(det_name, 1.0))

        weight_arr = np.array(weight_list, dtype=float)
        weight_arr /= weight_arr.sum()
        fused_score = float(np.average(detector_ranks, weights=weight_arr))
        is_anomaly = fused_score >= self.zero_day_artifact['threshold']
        return is_anomaly, fused_score, detector_raw_scores

    def predict(self, X_raw, feature_names):
        # Passes the dataframe directly so scikit-learn doesn't throw a missing feature names warning
        X_scaled = self.scaler.transform(X_raw[feature_names])
        is_anomaly, anomaly_score, detector_scores = self.score_zero_day(X_scaled)

        class_pred_enc = self.ensemble.predict(X_scaled)[0]
        class_pred = self.label_encoder.inverse_transform([class_pred_enc])[0]
        proba = self.ensemble.predict_proba(X_scaled)[0]
        confidence = proba.max()

        if is_anomaly and class_pred == 'Normal' and confidence >= 0.90:
            threat_level, action, reason = 'MEDIUM', 'ALLOW', 'Anomaly signal suppressed by high-confidence normal classification'
        elif is_anomaly:
            threat_level, action, reason = 'CRITICAL', 'DROP', 'Zero-Day Anomaly Detected (Calibrated Fusion)'
        elif class_pred != 'Normal':
            threat_level, action, reason = 'HIGH', 'DROP', f'Known Attack: {class_pred}'
        else:
            threat_level, action, reason = 'LOW', 'ALLOW', 'Normal Traffic'

        return {
            'threat_level': threat_level, 'action': action, 'classification': class_pred,
            'is_anomaly': bool(is_anomaly), 'anomaly_score': float(anomaly_score),
            'confidence': float(confidence), 'reason': reason, 'detector_scores': detector_scores,
        }


# ── Model Initialization ──────────────────────────────────────────
def initialize_engine(model_dir):
    print("\n⏳ Loading ML Models into RAM...")
    scaler = joblib.load(os.path.join(model_dir, 'scaler.pkl'))
    label_encoder = joblib.load(os.path.join(model_dir, 'label_encoder.pkl'))
    ensemble_model = joblib.load(os.path.join(model_dir, 'ensemble_model.pkl'))
    zero_day_artifact = joblib.load(os.path.join(model_dir, 'zero_day_artifact.pkl'))
    
    one_class_svm = joblib.load(os.path.join(model_dir, 'one_class_svm.pkl'))
    pca_model = joblib.load(os.path.join(model_dir, 'pca_model.pkl'))
    
    elliptic_path = os.path.join(model_dir, 'elliptic_envelope.pkl')
    elliptic_model = joblib.load(elliptic_path) if os.path.exists(elliptic_path) else None

    # Load PyTorch Models Correctly (Architecture -> State Dict)
    mlp_ae, transformer_ae = None, None
    num_features = len(FINAL_FEATURES)
    
    try:
        # Load MLP
        mlp_ae = MLPAutoencoder(input_dim=num_features)
        mlp_state = torch.load(os.path.join(model_dir, 'mlp_autoencoder.pt'), map_location=torch.device('cpu'))
        # If saved via DataParallel, remove 'module.' prefix
        if list(mlp_state.keys())[0].startswith('module.'):
            mlp_state = {k.replace('module.', ''): v for k, v in mlp_state.items()}
        mlp_ae.load_state_dict(mlp_state)
        mlp_ae.eval()
        
        # Load Transformer
        transformer_ae = TransformerAutoencoder(input_dim=num_features)
        trans_state = torch.load(os.path.join(model_dir, 'transformer_autoencoder.pt'), map_location=torch.device('cpu'))
        if list(trans_state.keys())[0].startswith('module.'):
            trans_state = {k.replace('module.', ''): v for k, v in trans_state.items()}
        transformer_ae.load_state_dict(trans_state)
        transformer_ae.eval()
        
    except Exception as e:
        print(f"⚠️ PyTorch Load Warning: {e}")
        mlp_ae, transformer_ae = None, None # Fallback safely

    detector_models = {
        'one_class_svm': one_class_svm, 'pca_model': pca_model,
        'mlp_ae': mlp_ae, 'transformer_ae': transformer_ae, 'elliptic_model': elliptic_model,
    }

    pipe = CloudGuardInferencePipeline(scaler, label_encoder, ensemble_model, zero_day_artifact, detector_models)
    print("✅ Inference Pipeline Initialized Successfully.\n")
    return pipe

# Load the models globally BEFORE polling starts
pipeline = initialize_engine(MODEL_DIR)

# ── Feature Engineering State ─────────────────────────────────────
session_state = {}   

def get_session_features(srcaddr, flag_syn, flag_ack, is_rejected, dstport, start_ts, duration, flag_urg, flag_fin, bytes_per_packet):
    if srcaddr not in session_state:
        session_state[srcaddr] = []

    is_short_flow = 1 if duration < 0.2 else 0
    has_abnormal_flags = 1 if (flag_urg or flag_fin) else 0

    session_state[srcaddr].append({
        'ts': float(start_ts), 'syn': int(flag_syn), 'ack': int(flag_ack), 'rej': int(is_rejected),
        'port': int(dstport), 'short': is_short_flow, 'abnormal': has_abnormal_flags, 'bpp': float(bytes_per_packet)
    })

    cutoff_ts = float(start_ts) - STATE_WINDOW_SEC
    session_state[srcaddr] = [f for f in session_state[srcaddr] if f['ts'] >= cutoff_ts]

    active_flows = session_state[srcaddr]
    flow_count   = len(active_flows)
    
    syn_cum      = sum(f['syn'] for f in active_flows)
    ack_cum      = sum(f['ack'] for f in active_flows)
    rejected_cum = sum(f['rej'] for f in active_flows)
    seen_ports   = set(f['port'] for f in active_flows)
    short_cum    = sum(f['short'] for f in active_flows)
    abnormal_cum = sum(f['abnormal'] for f in active_flows)

    unique_dst_ports_per_src = len(seen_ports)

    bpp_list = [f['bpp'] for f in active_flows]
    if len(bpp_list) > 1:
        mean_bpp = sum(bpp_list) / len(bpp_list)
        variance = sum((x - mean_bpp) ** 2 for x in bpp_list) / (len(bpp_list) - 1)
        bytes_per_packet_std_dev = math.sqrt(variance)
    else:
        bytes_per_packet_std_dev = 0.0

    if flow_count >= 5:
        syn_to_ack_ratio_per_src = syn_cum / (ack_cum + 1)
        rejected_ratio_per_src   = rejected_cum / flow_count
    else:
        syn_to_ack_ratio_per_src = 0.0
        rejected_ratio_per_src   = 0.0

    flow_count_per_src_window = math.log2(flow_count + 1)

    if flow_count > 1:
        min_ts = min(f['ts'] for f in active_flows)
        max_ts = max(f['ts'] for f in active_flows)
        active_seconds = max(max_ts - min_ts, 1.0)
    else:
        active_seconds = 1.0
    
    flows_velocity = flow_count / active_seconds
    short_flow_ratio = short_cum / flow_count if flow_count > 0 else 0.0

    return (unique_dst_ports_per_src, syn_to_ack_ratio_per_src, rejected_ratio_per_src, 
            flow_count_per_src_window, flows_velocity, short_flow_ratio, 
            bytes_per_packet_std_dev, abnormal_cum)


def prepare_live_row(raw_row):
    try:
        start  = float(raw_row.get('start', 0))
        end    = float(raw_row.get('end', 0))
        if start <= 0 or end <= 0 or end <= start:
            return None

        duration = max(end - start, 0.001)
        packets  = float(raw_row.get('packets', 0)) or 0
        bytess   = float(raw_row.get('bytes',   0)) or 0
        dstport  = float(raw_row.get('dstport', 0)) or 0
        protocol = float(raw_row.get('protocol', 0)) or 0
        action   = str(raw_row.get('action', ''))
        srcaddr  = str(raw_row.get('srcaddr', ''))
        dstaddr  = str(raw_row.get('dstaddr', ''))
        tcp_raw  = int(float(raw_row.get('tcp-flags', 0) or 0))

        packet_rate      = packets / duration
        byte_rate        = bytess  / duration
        bytes_per_packet = bytess / packets if packets > 0 else 0

        is_accepted = int(action == 'ACCEPT')
        is_rejected = int(action == 'REJECT')
        is_privileged_port = int(dstport < 1024)
        is_high_port       = int(dstport > 49152)

        is_tcp  = int(protocol == 6)
        is_udp  = int(protocol == 17)
        is_icmp = int(protocol == 1)

        flag_syn = int((tcp_raw & 2)  > 0)
        flag_ack = int((tcp_raw & 16) > 0)
        flag_rst = int((tcp_raw & 4)  > 0)
        flag_fin = int((tcp_raw & 1)  > 0)
        flag_psh = int((tcp_raw & 8)  > 0)
        flag_urg = int((tcp_raw & 32) > 0)
        syn_ack_flow = int((tcp_raw & 18) == 18)
        syn_only = int(((tcp_raw & 2) > 0) and ((tcp_raw & 16) == 0))

        def is_private(ip):
            try:
                o = list(map(int, str(ip).split('.')))
                return int(o[0] == 10 or (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 192 and o[1] == 168))
            except:
                return 0

        srcport = float(raw_row.get('srcport', 0)) or 0
        src_is_private = is_private(srcaddr)
        dst_is_private = is_private(dstaddr)

        # Blue Team Filter
        if src_is_private == 1:
            if srcport <= 1024 or flag_rst == 1 or action == 'REJECT' or syn_ack_flow == 1:
                return None
        
        unique_ports_window = 1.0
        avg_bytes_window    = bytess

        (unique_dst_ports_per_src, syn_to_ack_ratio_per_src, rejected_ratio_per_src,
         flow_count_per_src_window, flows_velocity, short_flow_ratio,
         bytes_per_packet_std_dev, abnormal_flags_per_window) = get_session_features(
             srcaddr, flag_syn, flag_ack, is_rejected, dstport, start, duration, flag_urg, flag_fin, bytes_per_packet)

        row_dict = {
            'duration': duration, 'packet_rate': packet_rate, 'byte_rate': byte_rate, 'bytes_per_packet': bytes_per_packet,
            'is_accepted': is_accepted, 'is_rejected': is_rejected, 'is_privileged_port': is_privileged_port,
            'is_high_port': is_high_port, 'is_tcp': is_tcp, 'is_udp': is_udp, 'is_icmp': is_icmp,
            'flag_syn': flag_syn, 'flag_ack': flag_ack, 'flag_rst': flag_rst, 'flag_fin': flag_fin,
            'flag_psh': flag_psh, 'flag_urg': flag_urg, 'syn_ack_flow': syn_ack_flow, 'syn_only': syn_only,
            'src_is_private': src_is_private, 'dst_is_private': dst_is_private, 'flows_per_window': flows_velocity,
            'unique_ports_window': unique_ports_window, 'avg_bytes_window': avg_bytes_window,
            'unique_dst_ports_per_src': unique_dst_ports_per_src, 'syn_to_ack_ratio_per_src': syn_to_ack_ratio_per_src,
            'rejected_ratio_per_src': rejected_ratio_per_src, 'flow_count_per_src_window': flow_count_per_src_window,
            'short_flow_ratio': short_flow_ratio, 'bytes_per_packet_std_dev': bytes_per_packet_std_dev,
            'abnormal_flags_per_window': abnormal_flags_per_window
        }
        return pd.DataFrame([row_dict]), srcaddr, start
    except Exception as e:
        return None


# ── CloudWatch Poller ─────────────────────────────────────────────
logs_client = boto3.client('logs', region_name=REGION)

def fetch_cloudwatch_events(start_ts, end_ts):
    events = []
    paginator = logs_client.get_paginator('filter_log_events')
    try:
        for page in paginator.paginate(logGroupName=LOG_GROUP, startTime=start_ts, endTime=end_ts):
            events.extend(page.get('events', []))
    except Exception as e:
        print(f"\n⚠️ Error fetching CloudWatch logs: {e}")
    return events

def process_events(events):
    if not events:
        return 0, 0

    messages = [e['message'] for e in events if not e['message'].startswith('version')]
    if not messages:
        return 0, 0

    raw_text = "\n".join(messages)
    df_live = pd.read_csv(io.StringIO(raw_text), sep=r'\s+', names=VPC_COLUMNS, on_bad_lines='skip', dtype={'srcaddr': str, 'dstaddr': str})

    rows_processed = 0
    alerts_found   = 0

    for _, raw_row in df_live.iterrows():
        parsed = prepare_live_row(raw_row)
        if parsed is None: continue

        X_raw, srcaddr, start_ts = parsed
        rows_processed += 1
        
        ts_formatted = pd.to_datetime(start_ts, unit='s').strftime('%Y-%m-%d %H:%M:%S')
        log_id = hashlib.md5(f"{srcaddr}{start_ts}".encode()).hexdigest()[:8].upper()

        result = pipeline.predict(X_raw, FINAL_FEATURES)
        
        threat = result['threat_level']
        action = result['action']
        score  = f"{result['anomaly_score']:.2f}"
        
        if threat in ('HIGH', 'CRITICAL'):
            alerts_found += 1

        # 🚀 NEW: Send EVERY processed event to the dashboard (Normal & Critical)
        try:
            # Combine the ML classification and the reason into one detailed string
            detailed_reason = f"[{result['classification']}] {result['reason']}"

            payload = {
                "src_ip": srcaddr,
                "classification": threat,  # <-- Now shows severity level
                "threat_level": threat,
                "anomaly_score": float(result['anomaly_score']),
                "action": action,
                "reason": detailed_reason,  # <-- Now contains the ML signature + details
                "bytes_transferred": int(float(raw_row.get('bytes', 0) or 0)),
                "packets_per_second": float(X_raw['packet_rate'].iloc[0])
            }
            # Fire and forget (1-second timeout so it never blocks the poller)
            requests.post(DASHBOARD_URL, json=payload, headers=API_HEADERS, timeout=1)
        except Exception as e:
            pass  # Fail silently if the dashboard is unreachable

        if threat == 'CRITICAL': COLOR = '\033[91m'
        elif threat == 'HIGH': COLOR = '\033[95m'
        elif threat == 'MEDIUM': COLOR = '\033[93m'
        else: COLOR = '\033[92m'
            
        RESET = '\033[0m'
        action_display = f"🛑 {action}" if action == 'DROP' else f"✅ {action}"
        
        if not ALERT_ONLY or threat in ('HIGH', 'CRITICAL'):
            print(f"{log_id:<10} | {ts_formatted:<20} | {srcaddr:<15} | {COLOR}{threat:<10}{RESET} | {score:<7} | {COLOR}{action_display:<15}{RESET}")

    return rows_processed, alerts_found


# ── Main Loop ─────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 95)
    print(" 🛡️ CLOUDGUARD SOC DASHBOARD - L7 HEURISTICS ACTIVE")
    print(f"   Log Group : {LOG_GROUP}")
    print(f"   Interval  : {POLL_INTERVAL}s (Buffer: {CW_DELAY_SEC}s)")
    print(f"   Dashboard : {DASHBOARD_URL}")
    print("=" * 95)
    print(f"{'LOG ID':<10} | {'TIMESTAMP':<20} | {'SOURCE IP':<15} | {'THREAT':<10} | {'SCORE':<7} | {'ACTION'}")
    print("-" * 95)

    last_poll_time_ms = int((time.time() - CW_DELAY_SEC - POLL_INTERVAL) * 1000)

    try:
        while True:
            now_ms = int(time.time() * 1000)
            end_time_ms = now_ms - (CW_DELAY_SEC * 1000)

            if end_time_ms > last_poll_time_ms:
                events = fetch_cloudwatch_events(last_poll_time_ms, end_time_ms)
                process_events(events)
                last_poll_time_ms = end_time_ms
                
            time.sleep(POLL_INTERVAL)

    except KeyboardInterrupt:
        print("\n\n🛑 Poller stopped by user (Ctrl+C)")
