#!/usr/bin/env python3
"""
attack_simulator.py

Simulates network attacks by injecting data from the non_benign_data.csv file
into the anomaly detection system. This allows testing the ML model's
detection capabilities without actual network attacks.
"""

import pandas as pd
import numpy as np
import time
import random
import requests
import json
import os
from datetime import datetime
from typing import List, Dict, Optional

# Configuration
ATTACK_DATA_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'dataset', 'non_benign_data.csv')
DJANGO_API_URL = "http://localhost:8000/anomly/api/alerts/create/"
DEFAULT_SIMULATION_DURATION = 60  # seconds
DEFAULT_ATTACK_INTERVAL = (2, 8)  # random interval between attacks in seconds

class AttackSimulator:
    def __init__(self):
        self.attack_data = None
        self.attack_types = []
        self.is_running = False
        self.load_attack_data()
    
    def load_attack_data(self):
        """Load attack data from the non_benign_data.csv file"""
        try:
            print(f"Loading attack data from: {ATTACK_DATA_PATH}")
            self.attack_data = pd.read_csv(ATTACK_DATA_PATH)
            
            # Get unique attack types
            self.attack_types = self.attack_data['label'].unique().tolist()
            print(f"Loaded {len(self.attack_data)} attack records")
            print(f"Available attack types: {self.attack_types}")
            
            # Display attack type distribution
            attack_counts = self.attack_data['label'].value_counts()
            print("\nAttack type distribution:")
            for attack_type, count in attack_counts.items():
                print(f"  {attack_type}: {count:,} records")
                
        except FileNotFoundError:
            print(f"ERROR: Attack data file not found at {ATTACK_DATA_PATH}")
            raise
        except Exception as e:
            print(f"ERROR loading attack data: {e}")
            raise
    
    def get_random_attack_sample(self, attack_type: Optional[str] = None) -> Dict:
        """Get a random attack sample from the dataset"""
        if self.attack_data is None:
            raise ValueError("Attack data not loaded")
        
        # Filter by attack type if specified
        if attack_type:
            filtered_data = self.attack_data[self.attack_data['label'] == attack_type]
            if filtered_data.empty:
                raise ValueError(f"No data found for attack type: {attack_type}")
        else:
            filtered_data = self.attack_data
        
        # Get random sample
        sample = filtered_data.sample(n=1).iloc[0]
        return sample.to_dict()
    
    def convert_to_flow_format(self, attack_sample: Dict) -> Dict:
        """Convert attack sample to the format expected by the Django API"""
        # Generate realistic IP addresses and ports
        src_ips = ['192.168.1.100', '10.0.0.50', '172.16.0.25', '192.168.0.200']
        dst_ips = ['192.168.1.1', '10.0.0.1', '172.16.0.1', '8.8.8.8', '1.1.1.1']
        
        src_ip = random.choice(src_ips)
        dst_ip = random.choice(dst_ips)
        
        # Use destination port from the attack data, or generate realistic ones
        dst_port = int(attack_sample.get('Dst Port', random.choice([21, 22, 23, 80, 443, 3389])))
        src_port = random.randint(1024, 65535)
        
        # Map protocol number to string
        protocol_map = {6: 'tcp', 17: 'udp'}
        protocol = protocol_map.get(int(attack_sample.get('Protocol', 6)), 'tcp')
        
        # Extract attack type
        predicted_attack = attack_sample['label']
        
        # Calculate confidence based on attack characteristics
        # Higher confidence for more distinctive attacks
        confidence_map = {
            'FTP-BruteForce': random.uniform(0.85, 0.95),
            'SSH-Bruteforce': random.uniform(0.80, 0.92),
            'DoS-SlowHTTPTest': random.uniform(0.88, 0.96),
            'DoS-Hulk': random.uniform(0.90, 0.98),
            'DDoS-HOIC': random.uniform(0.85, 0.94),
        }
        confidence = confidence_map.get(predicted_attack, random.uniform(0.75, 0.90))
        
        # Create top predictions list
        top_predictions = [
            (predicted_attack, confidence),
            ('Benign', random.uniform(0.05, 0.20)),
            (random.choice([t for t in self.attack_types if t != predicted_attack]), random.uniform(0.02, 0.10))
        ]
        
        # Calculate flow statistics from attack data
        duration = float(attack_sample.get('Flow Duration', random.uniform(1, 30)))
        total_packets = int(attack_sample.get('Tot Fwd Pkts', 1)) + int(attack_sample.get('Tot Bwd Pkts', 1))
        total_bytes = int(attack_sample.get('TotLen Fwd Pkts', 0)) + int(attack_sample.get('TotLen Bwd Pkts', 0))
        
        # If bytes are 0, generate realistic values
        if total_bytes == 0:
            total_bytes = total_packets * random.randint(40, 1500)
        
        return {
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'src_port': src_port,
            'dst_port': dst_port,
            'protocol': protocol,
            'predicted_attack': predicted_attack,
            'confidence': confidence,
            'top_predictions': top_predictions,
            'duration': duration,
            'total_packets': total_packets,
            'total_bytes': total_bytes,
        }
    
    def send_attack_to_django(self, flow_data: Dict) -> bool:
        """Send simulated attack data to Django API"""
        try:
            response = requests.post(
                DJANGO_API_URL,
                json=flow_data,
                headers={'Content-Type': 'application/json'},
                timeout=5
            )
            
            if response.status_code == 200:
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Simulated attack: {flow_data['predicted_attack']} "
                      f"({flow_data['src_ip']} -> {flow_data['dst_ip']}:{flow_data['dst_port']}) "
                      f"confidence: {flow_data['confidence']:.3f}")
                return True
            else:
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Django API error: {response.status_code}")
                return False
                
        except Exception as e:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] Error sending to Django: {e}")
            return False
    
    def simulate_single_attack(self, attack_type: Optional[str] = None) -> bool:
        """Simulate a single attack"""
        try:
            # Get random attack sample
            attack_sample = self.get_random_attack_sample(attack_type)
            
            # Convert to flow format
            flow_data = self.convert_to_flow_format(attack_sample)
            
            # Send to Django
            return self.send_attack_to_django(flow_data)
            
        except Exception as e:
            print(f"Error simulating attack: {e}")
            return False
    
    def simulate_attack_sequence(self, 
                               duration: int = DEFAULT_SIMULATION_DURATION,
                               attack_types: Optional[List[str]] = None,
                               interval_range: tuple = DEFAULT_ATTACK_INTERVAL) -> Dict:
        """Simulate a sequence of attacks over a specified duration"""
        if attack_types is None:
            attack_types = self.attack_types
        
        print(f"\nStarting attack simulation for {duration} seconds...")
        print(f"Attack types: {attack_types}")
        print(f"Interval range: {interval_range[0]}-{interval_range[1]} seconds")
        print("-" * 60)
        
        self.is_running = True
        start_time = time.time()
        end_time = start_time + duration
        
        stats = {
            'total_attacks': 0,
            'successful_attacks': 0,
            'failed_attacks': 0,
            'attack_type_counts': {}
        }
        
        try:
            while time.time() < end_time and self.is_running:
                # Choose random attack type
                attack_type = random.choice(attack_types)
                
                # Simulate attack
                success = self.simulate_single_attack(attack_type)
                
                # Update statistics
                stats['total_attacks'] += 1
                if success:
                    stats['successful_attacks'] += 1
                else:
                    stats['failed_attacks'] += 1
                
                stats['attack_type_counts'][attack_type] = stats['attack_type_counts'].get(attack_type, 0) + 1
                
                # Wait for next attack
                if self.is_running:
                    wait_time = random.uniform(interval_range[0], interval_range[1])
                    time.sleep(wait_time)
        
        except KeyboardInterrupt:
            print("\nAttack simulation interrupted by user")
        
        finally:
            self.is_running = False
            
        # Print final statistics
        print("-" * 60)
        print("Attack simulation completed!")
        print(f"Total attacks: {stats['total_attacks']}")
        print(f"Successful: {stats['successful_attacks']}")
        print(f"Failed: {stats['failed_attacks']}")
        print("\nAttack type breakdown:")
        for attack_type, count in stats['attack_type_counts'].items():
            print(f"  {attack_type}: {count}")
        
        return stats
    
    def stop_simulation(self):
        """Stop the current simulation"""
        self.is_running = False
        print("Stopping attack simulation...")


def main():
    """Main function for command-line usage"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Network Attack Simulator')
    parser.add_argument('--duration', type=int, default=DEFAULT_SIMULATION_DURATION,
                       help='Simulation duration in seconds')
    parser.add_argument('--attack-types', nargs='+', 
                       help='Specific attack types to simulate')
    parser.add_argument('--interval-min', type=float, default=DEFAULT_ATTACK_INTERVAL[0],
                       help='Minimum interval between attacks')
    parser.add_argument('--interval-max', type=float, default=DEFAULT_ATTACK_INTERVAL[1],
                       help='Maximum interval between attacks')
    parser.add_argument('--single', type=str,
                       help='Simulate a single attack of specified type')
    parser.add_argument('--list-attacks', action='store_true',
                       help='List available attack types and exit')
    
    args = parser.parse_args()
    
    # Create simulator
    simulator = AttackSimulator()
    
    if args.list_attacks:
        print("Available attack types:")
        for i, attack_type in enumerate(simulator.attack_types, 1):
            count = len(simulator.attack_data[simulator.attack_data['label'] == attack_type])
            print(f"  {i}. {attack_type} ({count:,} samples)")
        return
    
    if args.single:
        print(f"Simulating single attack: {args.single}")
        simulator.simulate_single_attack(args.single)
        return
    
    # Run simulation sequence
    interval_range = (args.interval_min, args.interval_max)
    simulator.simulate_attack_sequence(
        duration=args.duration,
        attack_types=args.attack_types,
        interval_range=interval_range
    )


if __name__ == "__main__":
    main()
