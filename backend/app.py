from flask import Flask, jsonify, request
from flask_cors import CORS
from packet_sniffer import NetworkSniffer
from ml_model.train_model import NIDSModel
import threading
import time
import json
from datetime import datetime

app = Flask(__name__)
CORS(app)

# Initialize components
sniffer = NetworkSniffer()
ml_model = NIDSModel()

# Store alerts and statistics
alerts = []
statistics = {
    'total_packets': 0,
    'malicious_packets': 0,
    'normal_packets': 0,
    'start_time': datetime.now().isoformat()
}

@app.route('/api/start-sniffing', methods=['POST'])
def start_sniffing():
    """Start network packet sniffing"""
    try:
        interface = request.json.get('interface')
        sniffer.start_sniffing(interface)
        
        return jsonify({
            'status': 'success',
            'message': f'Started sniffing on interface {interface}'
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/api/stop-sniffing', methods=['POST'])
def stop_sniffing():
    """Stop network packet sniffing"""
    try:
        sniffer.stop_sniffing()
        return jsonify({
            'status': 'success',
            'message': 'Stopped sniffing'
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/api/analyze-packets', methods=['GET'])
def analyze_packets():
    """Analyze recent packets and return results"""
    try:
        recent_features = sniffer.get_recent_features(50)
        
        if not recent_features:
            return jsonify({
                'status': 'success',
                'predictions': [],
                'statistics': statistics
            })
        
        # Convert to DataFrame for ML model
        import pandas as pd
        features_df = pd.DataFrame(recent_features)
        
        # Make predictions
        predictions = ml_model.predict(features_df)
        
        # Update statistics
        statistics['total_packets'] += len(predictions)
        malicious_count = sum(1 for p in predictions if p['is_malicious'])
        statistics['malicious_packets'] += malicious_count
        statistics['normal_packets'] += len(predictions) - malicious_count
        
        # Create alerts for malicious packets
        for pred in predictions:
            if pred['is_malicious']:
                alert = {
                    'id': len(alerts) + 1,
                    'timestamp': datetime.now().isoformat(),
                    'message': f'Malicious network activity detected',
                    'confidence': pred['confidence'],
                    'src_ip': pred['features'].get('src_ip', 'Unknown'),
                    'dst_ip': pred['features'].get('dst_ip', 'Unknown'),
                    'severity': 'high' if pred['confidence'] > 0.8 else 'medium'
                }
                alerts.append(alert)
        
        return jsonify({
            'status': 'success',
            'predictions': predictions,
            'statistics': statistics,
            'recent_alerts': alerts[-10:] # Last 10 alerts
        })
        
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """Get all security alerts"""
    return jsonify({
        'status': 'success',
        'alerts': alerts[-50:] # Last 50 alerts
    })

@app.route('/api/statistics', methods=['GET'])
def get_statistics():
    """Get current statistics"""
    return jsonify({
        'status': 'success',
        'statistics': statistics
    })

# @app.route('/api/train-model', methods=['POST'])
# def train_model():
#     """Retrain the ML model"""
#     try:
#         accuracy = ml_model.train()
#         return jsonify({
#             'status': 'success',
#             'message': f'Model retrained with accuracy: {accuracy:.4f}'
#         })
#     except Exception as e:
#         return jsonify({
#             'status': 'error',
#             'message': str(e)
#         }), 500

@app.route('/api/train-model', methods=['POST'])
def train_model():
    """Retrain the ML model with specified dataset"""
    try:
        dataset_type = request.json.get('dataset_type', 'synthetic')
        accuracy = ml_model.train(dataset_type)
        return jsonify({
            'status': 'success',
            'message': f'Model trained with {dataset_type} dataset. Accuracy: {accuracy:.4f}'
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500
        
        
        
@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'sniffing_status': 'active' if sniffer.is_sniffing else 'inactive'
    })

if __name__ == '__main__':
    # Train model on startup if not already trained
    print("Initializing NIDS...")
    ml_model.load_model()
    
    # Start background analysis thread
    def background_analysis():
        while True:
            if sniffer.is_sniffing:
                # Analyze packets every 5 seconds
                time.sleep(5)
            else:
                time.sleep(1)
                
    analysis_thread = threading.Thread(target=background_analysis)
    analysis_thread.daemon = True
    analysis_thread.start()
    
    print("Starting Flask server on http://localhost:5000")
    app.run(debug=True, host='0.0.0.0', port=5000)
    
    
    
#     @app.route('/api/train-model', methods=['POST'])
# def train_model():
#     """Retrain the ML model with specified dataset"""
#     try:
#         dataset_type = request.json.get('dataset_type', 'synthetic')
#         accuracy = ml_model.train(dataset_type)
#         return jsonify({
#             'status': 'success',
#             'message': f'Model trained with {dataset_type} dataset. Accuracy: {accuracy:.4f}'
#         })
#     except Exception as e:
#         return jsonify({
#             'status': 'error',
#             'message': str(e)
#         }), 500