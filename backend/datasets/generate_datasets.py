import pandas as pd
import numpy as np
import os

def generate_synthetic_dataset():
    """Generate comprehensive synthetic dataset"""
    np.random.seed(42)
    num_samples = 5000
    
    data = []
    for i in range(num_samples):
        # 85% normal traffic, 15% attacks
        if np.random.random() < 0.85:
            # Normal traffic patterns
            protocol = np.random.choice([6, 17, 1], p=[0.6, 0.3, 0.1])
            if protocol == 6:  # TCP - web traffic
                sample = {
                    'timestamp': 1625097600 + i,
                    'src_ip': f"192.168.1.{np.random.randint(1, 255)}",
                    'dst_ip': f"142.250.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}",
                    'protocol': protocol,
                    'packet_length': np.random.randint(500, 1500),
                    'src_port': np.random.randint(49152, 65535),
                    'dst_port': np.random.choice([80, 443, 8080]),
                    'tcp_flags': 24,  # PSH+ACK
                    'window_size': np.random.randint(8192, 65535),
                    'length_norm': np.random.uniform(0.3, 1.0),
                    'is_web_service': 1,
                    'is_suspicious_port': 0,
                    'label': 'normal',
                    'attack_type': '-'
                }
            elif protocol == 17:  # UDP - DNS, VoIP
                sample = {
                    'timestamp': 1625097600 + i,
                    'src_ip': f"10.0.0.{np.random.randint(1, 255)}",
                    'dst_ip': "8.8.8.8",
                    'protocol': protocol,
                    'packet_length': np.random.randint(40, 512),
                    'src_port': np.random.randint(49152, 65535),
                    'dst_port': 53,
                    'tcp_flags': 0,
                    'window_size': 0,
                    'length_norm': np.random.uniform(0.03, 0.34),
                    'is_web_service': 0,
                    'is_suspicious_port': 0,
                    'label': 'normal',
                    'attack_type': '-'
                }
            else:  # ICMP
                sample = {
                    'timestamp': 1625097600 + i,
                    'src_ip': f"192.168.1.{np.random.randint(1, 255)}",
                    'dst_ip': "192.168.1.1",
                    'protocol': protocol,
                    'packet_length': np.random.randint(40, 100),
                    'src_port': 0,
                    'dst_port': 0,
                    'tcp_flags': 0,
                    'window_size': 0,
                    'length_norm': np.random.uniform(0.03, 0.07),
                    'is_web_service': 0,
                    'is_suspicious_port': 0,
                    'label': 'normal',
                    'attack_type': '-'
                }
        else:
            # Attack traffic
            attack_type = np.random.choice(['port_scan', 'ddos', 'backdoor', 'suspicious'])
            
            if attack_type == 'port_scan':
                sample = {
                    'timestamp': 1625097600 + i,
                    'src_ip': f"10.0.0.{np.random.randint(1, 50)}",
                    'dst_ip': f"192.168.1.{np.random.randint(1, 255)}",
                    'protocol': 6,
                    'packet_length': 68,
                    'src_port': np.random.randint(10000, 20000),
                    'dst_port': np.random.choice([21, 22, 23, 25, 53, 80, 443, 4444]),
                    'tcp_flags': 2,  # SYN
                    'window_size': 1024,
                    'length_norm': 0.045,
                    'is_web_service': 0,
                    'is_suspicious_port': np.random.choice([0, 1], p=[0.7, 0.3]),
                    'label': 'attack',
                    'attack_type': 'port_scan'
                }
            elif attack_type == 'ddos':
                sample = {
                    'timestamp': 1625097600 + i,
                    'src_ip': f"172.16.0.{np.random.randint(1, 255)}",
                    'dst_ip': "192.168.1.100",
                    'protocol': np.random.choice([6, 17]),
                    'packet_length': np.random.randint(40, 100),
                    'src_port': np.random.randint(20000, 30000),
                    'dst_port': 80,
                    'tcp_flags': 24,
                    'window_size': 512,
                    'length_norm': 0.05,
                    'is_web_service': 1,
                    'is_suspicious_port': 0,
                    'label': 'attack',
                    'attack_type': 'ddos'
                }
            else:  # backdoor/suspicious
                sample = {
                    'timestamp': 1625097600 + i,
                    'src_ip': f"192.168.1.{np.random.randint(200, 255)}",
                    'dst_ip': f"10.0.0.{np.random.randint(1, 255)}",
                    'protocol': 6,
                    'packet_length': np.random.randint(500, 1500),
                    'src_port': np.random.randint(30000, 40000),
                    'dst_port': np.random.choice([4444, 31337, 12345]),
                    'tcp_flags': 24,
                    'window_size': 2048,
                    'length_norm': 0.7,
                    'is_web_service': 0,
                    'is_suspicious_port': 1,
                    'label': 'attack',
                    'attack_type': 'backdoor'
                }
        data.append(sample)
    
    df = pd.DataFrame(data)
    df.to_csv('synthetic_training_data.csv', index=False)
    print(f"Generated synthetic dataset with {len(df)} records")
    return df

if __name__ == "__main__":
    os.makedirs('datasets', exist_ok=True)
    os.chdir('datasets')
    generate_synthetic_dataset()
    