"""
Run Unified Attack Detection System
Simple script to start the combined DoS + Brute Force detection
"""

import os
import sys
import subprocess

def main():
    print("🚀 Starting Unified Attack Detection System")
    print("=" * 50)
    print("This system detects:")
    print("  • Brute Force Attacks (SSH, FTP)")
    print("  • DoS Attacks (SYN Flood, UDP Flood, etc.)")
    print("  • All results appear in the same anomaly table")
    print("=" * 50)
    
    # Check if models exist
    models_to_check = [
        "data/model.pkl",  # Brute force model
        "dos_detection/models/dos_random_forest_model.pkl",  # DoS model
        "dos_detection/models/dos_label_encoder.pkl"
    ]
    
    missing_models = []
    for model_path in models_to_check:
        full_path = os.path.join(os.path.dirname(__file__), model_path)
        if not os.path.exists(full_path):
            missing_models.append(model_path)
    
    if missing_models:
        print("❌ Missing required models:")
        for model in missing_models:
            print(f"   - {model}")
        print("\nPlease ensure you have:")
        print("1. Trained the brute force model (existing)")
        print("2. Trained the DoS detection model")
        print("3. Both models are in the correct directories")
        return
    
    print("✅ All models found!")
    print("\n🔧 Starting unified inference system...")
    
    # Run the unified inference
    script_path = os.path.join(os.path.dirname(__file__), "data", "unified_attack_inference.py")
    
    try:
        subprocess.run([sys.executable, script_path], cwd=os.path.dirname(__file__))
    except KeyboardInterrupt:
        print("\n🛑 Unified detection stopped by user")
    except Exception as e:
        print(f"❌ Error running unified detection: {e}")

if __name__ == "__main__":
    main()
