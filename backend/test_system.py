import sys
import os

# Add current directory to path
sys.path.append(os.path.dirname(__file__))

from ml_model.train_model import NIDSModel
from packet_sniffer import NetworkSniffer

def test_system():
    print("Testing NIDS System...")
    
    # Test ML Model
    print("1. Testing ML Model...")
    try:
        model = NIDSModel()
        model.load_model()
        print("✅ ML Model: OK")
    except Exception as e:
        print(f"❌ ML Model Failed: {e}")
        print("Training new model...")
        model.train()
    
    # Test Packet Sniffer
    print("2. Testing Packet Sniffer...")
    try:
        sniffer = NetworkSniffer()
        features = sniffer.get_recent_features(5)
        print(f"✅ Packet Sniffer: OK (Generated {len(features)} packets)")
    except Exception as e:
        print(f"❌ Packet Sniffer Failed: {e}")
    
    # Test Prediction
    print("3. Testing Predictions...")
    try:
        if features:
            import pandas as pd
            features_df = pd.DataFrame(features)
            predictions = model.predict(features_df)
            print(f"✅ Predictions: OK ({len(predictions)} predictions made)")
        else:
            print("⚠️ Predictions: No features to test")
    except Exception as e:
        print(f"❌ Predictions Failed: {e}")
    
    print("\n🎯 System Test Complete!")

if __name__ == "__main__":
    test_system()