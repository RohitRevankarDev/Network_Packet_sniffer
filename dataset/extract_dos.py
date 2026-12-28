import pandas as pd

# --- Configuration ---
# 1. Change this to the name of your DoS dataset file
input_filename = 'dosdataset.csv'

# 2. This will be the name of the new file containing only DoS attack data
output_filename = 'dos_attacks_data.csv'

# 3. Labels to keep (DoS attacks only)
dos_labels = [
    'DoS Hulk', 'DoS GoldenEye', 'DoS slowloris', 'DoS Slowhttptest',
    'DDoS', 'Heartbleed', 'DoS attacks-Hulk', 'DoS attacks-GoldenEye', 
    'DoS attacks-Slowloris', 'DoS attacks-SlowHTTPTest',
    'DoS-Hulk', 'DoS-GoldenEye', 'DoS-slowloris', 'DoS-Slowhttptest',
    'SYN Flood', 'UDP Flood', 'ICMP Flood', 'HTTP Flood'
]

# 4. Label to remove (normal traffic)
label_to_remove = 'Benign'
# ---------------------

print(f"Loading '{input_filename}'...")

try:
    # Load the dataset
    df = pd.read_csv(input_filename)
    print(f"Original dataset shape: {df.shape}")
    
    # Clean column names
    df.columns = df.columns.str.strip()
    
    # Check if Label column exists
    if 'Label' not in df.columns:
        print("Error: 'Label' column not found in dataset")
        print("Available columns:", list(df.columns))
        exit(1)
    
    print(f"\nOriginal label distribution:")
    print(df['Label'].value_counts())
    
    # Filter for DoS attacks only
    # Method 1: Keep specific DoS labels
    dos_mask = df['Label'].isin(dos_labels)
    
    # Method 2: Keep anything containing 'DoS', 'DDoS', 'Flood', etc.
    dos_pattern_mask = df['Label'].str.contains('DoS|DDoS|Flood|slowloris|Hulk|GoldenEye|Heartbleed', case=False, na=False)
    
    # Combine both methods
    combined_mask = dos_mask | dos_pattern_mask
    
    # Remove benign traffic
    non_benign_mask = df['Label'] != label_to_remove
    
    # Final filter: DoS attacks only (no benign)
    final_mask = combined_mask & non_benign_mask
    
    dos_df = df[final_mask].copy()
    
    if len(dos_df) == 0:
        print("Warning: No DoS attacks found in dataset!")
        print("Available labels:", df['Label'].unique())
        
        # Fallback: remove only benign traffic
        print("Fallback: Extracting all non-benign traffic...")
        dos_df = df[df['Label'] != label_to_remove].copy()
    
    print(f"\nFiltered DoS dataset shape: {dos_df.shape}")
    print(f"DoS attacks label distribution:")
    print(dos_df['Label'].value_counts())
    
    # Save the filtered dataset
    dos_df.to_csv(output_filename, index=False)
    print(f"\nDoS attacks data saved to '{output_filename}'")
    
    # Summary statistics
    total_original = len(df)
    total_dos = len(dos_df)
    percentage = (total_dos / total_original) * 100
    
    print(f"\nSummary:")
    print(f"  Original samples: {total_original:,}")
    print(f"  DoS attack samples: {total_dos:,}")
    print(f"  Percentage of attacks: {percentage:.2f}%")
    print(f"  Reduction in size: {((total_original - total_dos) / total_original) * 100:.2f}%")
    
    # Show unique DoS attack types found
    unique_attacks = dos_df['Label'].unique()
    print(f"\nDoS attack types found ({len(unique_attacks)}):")
    for attack in sorted(unique_attacks):
        count = len(dos_df[dos_df['Label'] == attack])
        print(f"  - {attack}: {count:,} samples")

except FileNotFoundError:
    print(f"Error: File '{input_filename}' not found.")
    print("Please make sure the file exists in the current directory.")
except Exception as e:
    print(f"Error processing file: {e}")
    import traceback
    traceback.print_exc()

print("\nDoS dataset extraction completed!")
