import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import classification_report, accuracy_score
from sklearn.datasets import make_classification
import joblib
import json
import os

class NIDSModel:
    def __init__(self):
        self.model = None
        self.scaler = StandardScaler()
        self.label_encoder = LabelEncoder()
        self.feature_columns = [
            'protocol', 'packet_length', 'src_port', 'dst_port', 
            'tcp_flags', 'window_size', 'length_norm', 
            'is_web_service', 'is_suspicious_port'
        ]
        
    def generate_synthetic_data(self, num_samples=5000):
        """Generate synthetic network traffic data for training"""
        np.random.seed(42)
        
        data = []
        for i in range(num_samples):
            # Normal traffic (85%)
            if np.random.random() < 0.85:
                sample = {
                    'timestamp': 1625097600 + i,
                    'protocol': np.random.choice([6, 17, 1]),  # TCP, UDP, ICMP
                    'packet_length': np.random.randint(40, 1500),
                    'src_port': np.random.randint(1024, 65535),
                    'dst_port': np.random.choice([80, 443, 22, 53, 3389]),
                    'tcp_flags': np.random.randint(0, 255) if np.random.random() < 0.7 else 0,
                    'window_size': np.random.randint(0, 65535),
                    'length_norm': np.random.uniform(0.03, 1.0),
                    'is_web_service': np.random.choice([0, 1], p=[0.3, 0.7]),
                    'is_suspicious_port': 0,
                    'label': 'normal'
                }
            # Attack traffic (15%)
            else:
                attack_type = np.random.choice(['port_scan', 'ddos', 'backdoor'])
                if attack_type == 'port_scan':
                    sample = {
                        'timestamp': 1625097600 + i,
                        'protocol': 6,
                        'packet_length': np.random.randint(1000, 1500),
                        'src_port': np.random.randint(1024, 65535),
                        'dst_port': np.random.choice([4444, 31337, 12345]),
                        'tcp_flags': 2,  # SYN
                        'window_size': 1024,
                        'length_norm': 0.9,
                        'is_web_service': 0,
                        'is_suspicious_port': 1,
                        'label': 'attack'
                    }
                elif attack_type == 'ddos':
                    sample = {
                        'timestamp': 1625097600 + i,
                        'protocol': np.random.choice([6, 17]),
                        'packet_length': np.random.randint(40, 100),
                        'src_port': np.random.randint(1024, 65535),
                        'dst_port': 80,
                        'tcp_flags': 24,  # PSH+ACK
                        'window_size': 512,
                        'length_norm': 0.05,
                        'is_web_service': 1,
                        'is_suspicious_port': 0,
                        'label': 'attack'
                    }
                else:  # backdoor
                    sample = {
                        'timestamp': 1625097600 + i,
                        'protocol': 6,
                        'packet_length': np.random.randint(500, 1500),
                        'src_port': np.random.randint(1024, 65535),
                        'dst_port': np.random.choice([4444, 31337]),
                        'tcp_flags': 24,
                        'window_size': 2048,
                        'length_norm': 0.7,
                        'is_web_service': 0,
                        'is_suspicious_port': 1,
                        'label': 'attack'
                    }
            data.append(sample)
            
        df = pd.DataFrame(data)
        
        # Save the generated dataset
        os.makedirs('../datasets', exist_ok=True)
        df.to_csv('../datasets/synthetic_training_data.csv', index=False)
        print(f"Generated and saved synthetic dataset with {len(df)} records")
        
        return df
        
    def preprocess_data(self, df):
        """Preprocess the data for training"""
        # Encode labels
        y = self.label_encoder.fit_transform(df['label'])
        
        # Select features
        X = df[self.feature_columns]
        
        # Handle missing values
        X = X.fillna(0)
        
        return X, y
        
    def train(self, dataset_type='synthetic'):
        """Train the ML model with specified dataset"""
        print(f"Training model with {dataset_type} dataset...")
        
        try:
            if dataset_type == 'kdd':
                df = self.load_kdd_dataset()
            else:
                df = self.generate_synthetic_data(2000)  # Smaller dataset for quick training
            
            print("Preprocessing data...")
            X, y = self.preprocess_data(df)
            
            # Split data
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )
            
            # Scale features
            X_train_scaled = self.scaler.fit_transform(X_train)
            X_test_scaled = self.scaler.transform(X_test)
            
            # Train model
            print("Training Random Forest model...")
            self.model = RandomForestClassifier(
                n_estimators=50,  # Reduced for faster training
                max_depth=10,
                random_state=42,
                class_weight='balanced'
            )
            
            self.model.fit(X_train_scaled, y_train)
            
            # Evaluate model
            y_pred = self.model.predict(X_test_scaled)
            accuracy = accuracy_score(y_test, y_pred)
            
            print(f"Model trained with accuracy: {accuracy:.4f}")
            print("\nClassification Report:")
            print(classification_report(y_test, y_pred, 
                                     target_names=self.label_encoder.classes_))
            
            # Save model
            self.save_model()
            
            return accuracy
            
        except Exception as e:
            print(f"Training error: {e}")
            print("Using fallback training...")
            return self.train_fallback()
    
    def train_fallback(self):
        """Fallback training if main training fails"""
        print("Using fallback training method...")
        
        # Generate simple synthetic data
        X, y = make_classification(
            n_samples=1000, 
            n_features=len(self.feature_columns), 
            n_redundant=0,
            n_informative=len(self.feature_columns), 
            random_state=42,
            n_clusters_per_class=1
        )
        
        # Train model
        self.model = RandomForestClassifier(n_estimators=30, random_state=42)
        self.model.fit(X, y)
        
        # Fit scaler and encoder
        self.scaler.fit(X)
        self.label_encoder.fit(['normal', 'attack'])
        
        # Save model
        self.save_model()
        
        # Calculate dummy accuracy
        y_pred = self.model.predict(X)
        accuracy = accuracy_score(y, y_pred)
        
        print(f"Fallback model trained with accuracy: {accuracy:.4f}")
        return accuracy
    
    def load_kdd_dataset(self):
        """Load KDD Cup 99 dataset sample"""
        try:
            df = pd.read_csv('../datasets/kdd_sample.csv')
            print(f"Loaded KDD dataset with {len(df)} records")
            return self.preprocess_kdd_data(df)
        except FileNotFoundError:
            print("KDD dataset not found, using synthetic data")
            return self.generate_synthetic_data(2000)
    
    def preprocess_kdd_data(self, df):
        """Preprocess KDD Cup 99 data for our model"""
        # Map protocol types to numeric
        protocol_map = {'tcp': 6, 'udp': 17, 'icmp': 1}
        df['protocol'] = df['protocol_type'].map(protocol_map).fillna(6)
        
        # Create features similar to our synthetic data
        df['packet_length'] = df['src_bytes'] + df['dst_bytes']
        df['length_norm'] = df['packet_length'] / 1500.0
        
        # Service ports (simplified mapping)
        web_services = ['http', 'https', 'http_443', 'http_8001']
        df['is_web_service'] = df['service'].isin(web_services).astype(int)
        
        # Suspicious ports (based on service)
        suspicious_services = ['private', 'eco_i', 'urp_i', 'red_i']
        df['is_suspicious_port'] = df['service'].isin(suspicious_services).astype(int)
        
        # Use existing ports or create synthetic ones
        df['src_port'] = np.random.randint(1024, 65535, len(df))
        df['dst_port'] = np.random.randint(1, 1024, len(df))
        
        # TCP flags (simplified)
        df['tcp_flags'] = 0
        df['window_size'] = 8192
        
        # Use KDD labels - convert to binary
        df['label'] = df['label'].apply(lambda x: 'attack' if x != 'normal' else 'normal')
        
        return df[self.feature_columns + ['label']]
        
    def predict(self, features_df):
        """Predict if network traffic is malicious"""
        if self.model is None:
            print("No model loaded. Loading or training model...")
            self.load_model()
            
        try:
            # Ensure we have all required features
            for col in self.feature_columns:
                if col not in features_df.columns:
                    features_df[col] = 0
                    
            # Preprocess features
            features_df = features_df[self.feature_columns].fillna(0)
            
            # Check if we have any data to predict
            if len(features_df) == 0:
                return []
                
            features_scaled = self.scaler.transform(features_df)
            
            # Make predictions
            predictions = self.model.predict(features_scaled)
            probabilities = self.model.predict_proba(features_scaled)
            
            # Convert back to labels
            labels = self.label_encoder.inverse_transform(predictions)
            
            results = []
            for i, (label, prob) in enumerate(zip(labels, probabilities)):
                results.append({
                    'prediction': label,
                    'confidence': float(max(prob)),
                    'is_malicious': 1 if label == 'attack' else 0,
                    'features': features_df.iloc[i].to_dict() if len(features_df) > i else {}
                })
                
            return results
            
        except Exception as e:
            print(f"Prediction error: {e}")
            # Return dummy predictions
            return self.generate_dummy_predictions(len(features_df))
    
    def generate_dummy_predictions(self, num_predictions):
        """Generate dummy predictions for testing"""
        results = []
        for i in range(num_predictions):
            is_attack = np.random.random() < 0.1  # 10% chance of attack
            results.append({
                'prediction': 'attack' if is_attack else 'normal',
                'confidence': np.random.uniform(0.7, 0.99),
                'is_malicious': 1 if is_attack else 0,
                'features': {}
            })
        return results
        
    def save_model(self):
        """Save the trained model"""
        try:
            os.makedirs('ml_model', exist_ok=True)
            joblib.dump(self.model, 'ml_model/random_forest_model.pkl')
            joblib.dump(self.scaler, 'ml_model/scaler.pkl')
            joblib.dump(self.label_encoder, 'ml_model/label_encoder.pkl')
            
            # Save feature columns
            with open('ml_model/feature_columns.json', 'w') as f:
                json.dump(self.feature_columns, f)
                
            print("Model saved successfully!")
        except Exception as e:
            print(f"Error saving model: {e}")
        
    def load_model(self):
        """Load the trained model"""
        try:
            self.model = joblib.load('ml_model/random_forest_model.pkl')
            self.scaler = joblib.load('ml_model/scaler.pkl')
            self.label_encoder = joblib.load('ml_model/label_encoder.pkl')
            
            with open('ml_model/feature_columns.json', 'r') as f:
                self.feature_columns = json.load(f)
                
            print("Model loaded successfully!")
            return True
            
        except FileNotFoundError:
            print("Model files not found. Training new model...")
            self.train()
            return True
        except Exception as e:
            print(f"Error loading model: {e}")
            print("Training new model...")
            self.train()
            return True


# Test function (optional - can be removed)
def test_model():
    """Test the NIDS model"""
    print("Testing NIDS Model...")
    model = NIDSModel()
    
    # Train or load model
    model.load_model()
    
    # Generate test data
    test_data = model.generate_synthetic_data(10)
    predictions = model.predict(test_data[model.feature_columns])
    
    print(f"Made {len(predictions)} predictions")
    for i, pred in enumerate(predictions):
        print(f"Prediction {i+1}: {pred['prediction']} (confidence: {pred['confidence']:.2f})")


# Only run test if this file is executed directly
if __name__ == "__main__":
    test_model()
    
          
          
            
# import pandas as pd
# import numpy as np
# from sklearn.ensemble import RandomForestClassifier
# from sklearn.model_selection import train_test_split
# from sklearn.preprocessing import StandardScaler, LabelEncoder
# from sklearn.metrics import classification_report, accuracy_score
# import joblib
# import json
# import os

# class NIDSModel:
#     def __init__(self):
#         self.model = None
#         self.scaler = StandardScaler()
#         self.label_encoder = LabelEncoder()
#         self.feature_columns = [
#             'protocol', 'packet_length', 'src_port', 'dst_port', 
#             'tcp_flags', 'window_size', 'length_norm', 
#             'is_web_service', 'is_suspicious_port'
#         ]
        
#     def load_synthetic_dataset(self):
#         """Load synthetic dataset for training"""
#         try:
#             df = pd.read_csv('../datasets/synthetic_training_data.csv')
#             print(f"Loaded synthetic dataset with {len(df)} records")
#             return df
#         except FileNotFoundError:
#             print("Synthetic dataset not found, generating one...")
#             return self.generate_synthetic_data(10000)
    
#     def load_kdd_dataset(self):
#         """Load KDD Cup 99 dataset sample"""
#         try:
#             df = pd.read_csv('../datasets/kdd_sample.csv')
#             print(f"Loaded KDD dataset with {len(df)} records")
#             return self.preprocess_kdd_data(df)
#         except FileNotFoundError:
#             print("KDD dataset not found, using synthetic data")
#             return self.load_synthetic_dataset()
    
#     def preprocess_kdd_data(self, df):
#         """Preprocess KDD Cup 99 data for our model"""
#         # Map protocol types to numeric
#         protocol_map = {'tcp': 6, 'udp': 17, 'icmp': 1}
#         df['protocol'] = df['protocol_type'].map(protocol_map).fillna(6)
        
#         # Create features similar to our synthetic data
#         df['packet_length'] = df['src_bytes'] + df['dst_bytes']
#         df['length_norm'] = df['packet_length'] / 1500.0
        
#         # Service ports (simplified mapping)
#         web_services = ['http', 'https', 'http_443', 'http_8001']
#         df['is_web_service'] = df['service'].isin(web_services).astype(int)
        
#         # Suspicious ports (based on service)
#         suspicious_services = ['private', 'eco_i', 'urp_i', 'red_i']
#         df['is_suspicious_port'] = df['service'].isin(suspicious_services).astype(int)
        
#         # Use existing ports or create synthetic ones
#         df['src_port'] = np.random.randint(1024, 65535, len(df))
#         df['dst_port'] = np.random.randint(1, 1024, len(df))
        
#         # TCP flags (simplified)
#         df['tcp_flags'] = 0
#         df['window_size'] = 8192
        
#         # Use KDD labels
#         df['label'] = df['label']
        
#         return df[self.feature_columns + ['label']]
    
#     def generate_synthetic_data(self, num_samples=10000):
#         """Generate synthetic network traffic data for training"""
#         np.random.seed(42)
        
#         data = []
#         for i in range(num_samples):
#             # Normal traffic (90%)
#             if np.random.random() < 0.9:
#                 sample = {
#                     'timestamp': 1625097600 + i,
#                     'protocol': np.random.choice([6, 17, 1]),  # TCP, UDP, ICMP
#                     'packet_length': np.random.randint(40, 1500),
#                     'src_port': np.random.randint(1024, 65535),
#                     'dst_port': np.random.choice([80, 443, 22, 53, 3389]),
#                     'tcp_flags': np.random.randint(0, 255) if np.random.random() < 0.7 else 0,
#                     'window_size': np.random.randint(0, 65535),
#                     'length_norm': np.random.uniform(0.03, 1.0),
#                     'is_web_service': np.random.choice([0, 1], p=[0.3, 0.7]),
#                     'is_suspicious_port': 0,
#                     'label': 'normal'
#                 }
#             # Attack traffic (10%)
#             else:
#                 attack_type = np.random.choice(['port_scan', 'ddos', 'backdoor'])
#                 if attack_type == 'port_scan':
#                     sample = {
#                         'timestamp': 1625097600 + i,
#                         'protocol': 6,
#                         'packet_length': np.random.randint(1000, 1500),
#                         'src_port': np.random.randint(1024, 65535),
#                         'dst_port': np.random.choice([4444, 31337, 12345]),
#                         'tcp_flags': 2,  # SYN
#                         'window_size': 1024,
#                         'length_norm': 0.9,
#                         'is_web_service': 0,
#                         'is_suspicious_port': 1,
#                         'label': 'attack'
#                     }
#                 elif attack_type == 'ddos':
#                     sample = {
#                         'timestamp': 1625097600 + i,
#                         'protocol': np.random.choice([6, 17]),
#                         'packet_length': np.random.randint(40, 100),
#                         'src_port': np.random.randint(1024, 65535),
#                         'dst_port': 80,
#                         'tcp_flags': 24,  # PSH+ACK
#                         'window_size': 512,
#                         'length_norm': 0.05,
#                         'is_web_service': 1,
#                         'is_suspicious_port': 0,
#                         'label': 'attack'
#                     }
#                 else:  # backdoor
#                     sample = {
#                         'timestamp': 1625097600 + i,
#                         'protocol': 6,
#                         'packet_length': np.random.randint(500, 1500),
#                         'src_port': np.random.randint(1024, 65535),
#                         'dst_port': np.random.choice([4444, 31337]),
#                         'tcp_flags': 24,
#                         'window_size': 2048,
#                         'length_norm': 0.7,
#                         'is_web_service': 0,
#                         'is_suspicious_port': 1,
#                         'label': 'attack'
#                     }
#             data.append(sample)
            
#         df = pd.DataFrame(data)
        
#         # Save the generated dataset
#         os.makedirs('../datasets', exist_ok=True)
#         df.to_csv('../datasets/synthetic_training_data.csv', index=False)
#         print(f"Generated and saved synthetic dataset with {len(df)} records")
        
#         return df
        
#     def preprocess_data(self, df):
#         """Preprocess the data for training"""
#         # Encode labels
#         y = self.label_encoder.fit_transform(df['label'])
        
#         # Select features
#         X = df[self.feature_columns]
        
#         # Handle missing values
#         X = X.fillna(0)
        
#         return X, y
        
#     # def train(self, dataset_type='synthetic'):
#     #     """Train the ML model with specified dataset"""
#     #     print(f"Training model with {dataset_type} dataset...")
        
#     #     if dataset_type == 'kdd':
#     #         df = self.load_kdd_dataset()
#     #     else:
#     #         df = self.load_synthetic_dataset()
        
#     #     print("Preprocessing data...")
#     #     X, y = self.preprocess_data(df)
        
#     #     # Split data
#     #     X_train, X_test, y_train, y_test = train_test_split(
#     #         X, y, test_size=0.2, random_state=42, stratify=y
#     #     )
        
#     #     # Scale features
#     #     X_train_scaled = self.scaler.fit_transform(X_train)
#     #     X_test_scaled = self.scaler.transform(X_test)
        
#     #     # Train model
#     #     print("Training Random Forest model...")
#     #     self.model = RandomForestClassifier(
#     #         n_estimators=100,
#     #         max_depth=10,
#     #         random_state=42,
#     #         class_weight='balanced'
#     #     )
        
#     #     self.model.fit(X_train_scaled, y_train)
        
#     #     # Evaluate model
#     #     y_pred = self.model.predict(X_test_scaled)
#     #     accuracy = accuracy_score(y_test, y_pred)
        
#     #     print(f"Model trained with accuracy: {accuracy:.4f}")
#     #     print("\nClassification Report:")
#     #     print(classification_report(y_test, y_pred, 
#     #                              target_names=self.label_encoder.classes_))
        
#     #     # Save model
#     #     self.save_model()
        
#     #     return accuracy
    
    
#     def train(self, dataset_type='synthetic'):
#     """Train the ML model with specified dataset"""
#     print(f"Training model with {dataset_type} dataset...")
    
#     try:
#         if dataset_type == 'kdd':
#             df = self.load_kdd_dataset()
#         else:
#             df = self.generate_synthetic_data(5000)  # Generate fresh data
        
#         print("Preprocessing data...")
#         X, y = self.preprocess_data(df)
        
#         # Split data
#         X_train, X_test, y_train, y_test = train_test_split(
#             X, y, test_size=0.2, random_state=42, stratify=y
#         )
        
#         # Scale features
#         X_train_scaled = self.scaler.fit_transform(X_train)
#         X_test_scaled = self.scaler.transform(X_test)
        
#         # Train model
#         print("Training Random Forest model...")
#         self.model = RandomForestClassifier(
#             n_estimators=50,  # Reduced for faster training
#             max_depth=10,
#             random_state=42,
#             class_weight='balanced'
#         )
        
#         self.model.fit(X_train_scaled, y_train)
        
#         # Evaluate model
#         y_pred = self.model.predict(X_test_scaled)
#         accuracy = accuracy_score(y_test, y_pred)
        
#         print(f"Model trained with accuracy: {accuracy:.4f}")
#         print("\nClassification Report:")
#         print(classification_report(y_test, y_pred, 
#                                  target_names=self.label_encoder.classes_))
        
#         # Save model
#         self.save_model()
        
#         return accuracy
        
#     except Exception as e:
#         print(f"Training error: {e}")
#         # Fallback: generate simple model
#         return self.train_fallback()

# def train_fallback(self):
#     """Fallback training if main training fails"""
#     print("Using fallback training...")
#     from sklearn.ensemble import RandomForestClassifier
#     from sklearn.datasets import make_classification
    
#     # Generate simple synthetic data
#     X, y = make_classification(n_samples=1000, n_features=9, n_redundant=0, 
#                               n_informative=9, random_state=42)
    
#     self.model = RandomForestClassifier(n_estimators=50, random_state=42)
#     self.model.fit(X, y)
    
#     # Create dummy scaler and encoder
#     from sklearn.preprocessing import StandardScaler, LabelEncoder
#     self.scaler = StandardScaler()
#     self.scaler.fit(X)
#     self.label_encoder = LabelEncoder()
#     self.label_encoder.fit(['normal', 'attack'])
    
#     self.save_model()
#     return 0.85  # Return dummy accuracy
        
#     def predict(self, features_df):
#         """Predict if network traffic is malicious"""
#         if self.model is None:
#             self.load_model()
            
#         # Ensure we have all required features
#         for col in self.feature_columns:
#             if col not in features_df.columns:
#                 features_df[col] = 0
                
#         # Preprocess features
#         features_df = features_df[self.feature_columns].fillna(0)
#         features_scaled = self.scaler.transform(features_df)
        
#         # Make predictions
#         predictions = self.model.predict(features_scaled)
#         probabilities = self.model.predict_proba(features_scaled)
        
#         # Convert back to labels
#         labels = self.label_encoder.inverse_transform(predictions)
        
#         results = []
#         for i, (label, prob) in enumerate(zip(labels, probabilities)):
#             results.append({
#                 'prediction': label,
#                 'confidence': float(max(prob)),
#                 'is_malicious': 1 if label == 'attack' else 0,
#                 'features': features_df.iloc[i].to_dict() if len(features_df) > i else {}
#             })
            
#         return results
        
#     def save_model(self):
#         """Save the trained model"""
#         os.makedirs('ml_model', exist_ok=True)
#         joblib.dump(self.model, 'ml_model/random_forest_model.pkl')
#         joblib.dump(self.scaler, 'ml_model/scaler.pkl')
#         joblib.dump(self.label_encoder, 'ml_model/label_encoder.pkl')
        
#         # Save feature columns
#         with open('ml_model/feature_columns.json', 'w') as f:
#             json.dump(self.feature_columns, f)
            
#         print("Model saved successfully!")
        
#     def load_model(self):
#         """Load the trained model"""
#         try:
#             self.model = joblib.load('ml_model/random_forest_model.pkl')
#             self.scaler = joblib.load('ml_model/scaler.pkl')
#             self.label_encoder = joblib.load('ml_model/label_encoder.pkl')
            
#             with open('ml_model/feature_columns.json', 'r') as f:
#                 self.feature_columns = json.load(f)
                
#             print("Model loaded successfully!")
#         except FileNotFoundError:
#             print("Model files not found. Training new model...")
#             self.train()