# quick_test.py
import sys
import os

# Add current directory to Python path
sys.path.append(os.path.dirname(__file__))

try:
    from ml_model.train_model import NIDSModel
    print("✅ ML Model import successful")
    
    model = NIDSModel()
    print("✅ NIDSModel instance created")
    
    model.load_model()
    print("✅ Model loaded successfully")
    
    print("🎉 All tests passed!")
    
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()
    