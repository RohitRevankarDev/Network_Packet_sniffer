"""
DoS Attack Detection ML Model Trainer - Simplified Version
Trains machine learning models for DoS attack detection without visualization dependencies
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, cross_val_score, GridSearchCV
from sklearn.ensemble import RandomForestClassifier, IsolationForest, GradientBoostingClassifier
from sklearn.svm import SVC
from sklearn.preprocessing import StandardScaler, LabelEncoder, RobustScaler
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, f1_score
import joblib
from datetime import datetime
import os
import warnings
warnings.filterwarnings('ignore')

class DoSModelTrainerSimple:
    def __init__(self):
        self.models = {}
        self.scalers = {}
        self.label_encoder = LabelEncoder()
        self.feature_columns = []
        self.dos_features = []
        
    def load_and_preprocess_dataset(self, dataset_path):
        """Load and preprocess the CIC-IDS2018 dataset"""
        print(f"Loading dataset from {dataset_path}...")
        
        # Load dataset
        df = pd.read_csv(dataset_path)
        print(f"Dataset loaded: {df.shape[0]} samples, {df.shape[1]} features")
        
        # Clean column names (remove spaces)
        df.columns = df.columns.str.strip()
        
        # Handle infinite values and NaN
        df = df.replace([np.inf, -np.inf], np.nan)
        df = df.fillna(0)
        
        print(f"\nOriginal class distribution:")
        print(df['Label'].value_counts())
        
        # Create DoS-specific features from the existing columns
        df = self.engineer_dos_features(df)
        
        # Filter for DoS-related attacks and normal traffic
        dos_labels = ['Benign', 'DoS Hulk', 'DoS GoldenEye', 'DoS slowloris', 'DoS Slowhttptest', 
                     'DDoS', 'Heartbleed', 'DoS attacks-Hulk', 'DoS attacks-GoldenEye', 
                     'DoS attacks-Slowloris', 'DoS attacks-SlowHTTPTest']
        
        # Keep samples that match DoS patterns or are benign
        mask = df['Label'].isin(dos_labels) | df['Label'].str.contains('DoS|DDoS', case=False, na=False)
        df_filtered = df[mask].copy()
        
        if len(df_filtered) == 0:
            print("No DoS attacks found in dataset. Using all data and creating binary classification...")
            df_filtered = df.copy()
            # Create binary labels: Benign vs Attack
            df_filtered['Label'] = df_filtered['Label'].apply(lambda x: 'Benign' if x == 'Benign' else 'Attack')
        
        print(f"\nFiltered dataset: {df_filtered.shape[0]} samples")
        print(f"Class distribution after filtering:")
        print(df_filtered['Label'].value_counts())
        
        return df_filtered
    
    def engineer_dos_features(self, df):
        """Engineer DoS-specific features from the dataset"""
        print("Engineering DoS-specific features...")
        
        # Rate-based features (key for DoS detection)
        df['Packets_Per_Second'] = df['Flow Pkts/s']
        df['Bytes_Per_Second'] = df['Flow Byts/s']
        df['Fwd_Packets_Per_Second'] = df['Fwd Pkts/s']
        df['Bwd_Packets_Per_Second'] = df['Bwd Pkts/s']
        
        # Protocol analysis
        df['TCP_Flag_Ratio'] = (df['SYN Flag Cnt'] + df['ACK Flag Cnt'] + df['FIN Flag Cnt'] + df['RST Flag Cnt']) / (df['Tot Fwd Pkts'] + df['Tot Bwd Pkts'] + 1)
        df['SYN_Flood_Indicator'] = df['SYN Flag Cnt'] / (df['ACK Flag Cnt'] + 1)
        df['RST_Ratio'] = df['RST Flag Cnt'] / (df['Tot Fwd Pkts'] + df['Tot Bwd Pkts'] + 1)
        
        # Packet size analysis
        df['Avg_Packet_Size'] = df['Pkt Size Avg']
        df['Packet_Size_Variance'] = df['Pkt Len Var']
        df['Small_Packet_Indicator'] = (df['Pkt Len Mean'] < 100).astype(int)
        
        # Flow characteristics
        df['Flow_Duration_Seconds'] = df['Flow Duration'] / 1000000  # Convert to seconds
        df['Packets_Per_Flow'] = df['Tot Fwd Pkts'] + df['Tot Bwd Pkts']
        df['Bytes_Per_Flow'] = df['TotLen Fwd Pkts'] + df['TotLen Bwd Pkts']
        
        # Asymmetry features (important for DoS)
        df['Fwd_Bwd_Packet_Ratio'] = df['Tot Fwd Pkts'] / (df['Tot Bwd Pkts'] + 1)
        df['Fwd_Bwd_Bytes_Ratio'] = df['TotLen Fwd Pkts'] / (df['TotLen Bwd Pkts'] + 1)
        
        # Inter-arrival time features
        df['Flow_IAT_Variance'] = df['Flow IAT Std'] ** 2
        df['Fwd_IAT_Variance'] = df['Fwd IAT Std'] ** 2
        df['Bwd_IAT_Variance'] = df['Bwd IAT Std'] ** 2
        
        # Connection establishment patterns
        df['Connection_Success_Rate'] = df['ACK Flag Cnt'] / (df['SYN Flag Cnt'] + 1)
        df['Connection_Termination_Rate'] = df['FIN Flag Cnt'] / (df['Tot Fwd Pkts'] + df['Tot Bwd Pkts'] + 1)
        
        # Bulk transfer indicators
        df['Bulk_Transfer_Indicator'] = ((df['Fwd Blk Rate Avg'] > 0) | (df['Bwd Blk Rate Avg'] > 0)).astype(int)
        
        # Window size analysis
        df['Window_Size_Ratio'] = df['Init Fwd Win Byts'] / (df['Init Bwd Win Byts'] + 1)
        
        # Active/Idle time analysis
        df['Active_Time_Ratio'] = df['Active Mean'] / (df['Flow Duration'] + 1)
        df['Idle_Time_Ratio'] = df['Idle Mean'] / (df['Flow Duration'] + 1)
        
        # Store DoS-specific feature names
        self.dos_features = [
            'Packets_Per_Second', 'Bytes_Per_Second', 'Fwd_Packets_Per_Second', 'Bwd_Packets_Per_Second',
            'TCP_Flag_Ratio', 'SYN_Flood_Indicator', 'RST_Ratio', 'Avg_Packet_Size', 'Packet_Size_Variance',
            'Small_Packet_Indicator', 'Flow_Duration_Seconds', 'Packets_Per_Flow', 'Bytes_Per_Flow',
            'Fwd_Bwd_Packet_Ratio', 'Fwd_Bwd_Bytes_Ratio', 'Flow_IAT_Variance', 'Fwd_IAT_Variance',
            'Bwd_IAT_Variance', 'Connection_Success_Rate', 'Connection_Termination_Rate',
            'Bulk_Transfer_Indicator', 'Window_Size_Ratio', 'Active_Time_Ratio', 'Idle_Time_Ratio'
        ]
        
        return df
    
    def select_features(self, df):
        """Select the most relevant features for DoS detection"""
        print("Selecting features for DoS detection...")
        
        # Core network flow features
        core_features = [
            'Flow Byts/s', 'Flow Pkts/s', 'Fwd Pkts/s', 'Bwd Pkts/s',
            'Tot Fwd Pkts', 'Tot Bwd Pkts', 'TotLen Fwd Pkts', 'TotLen Bwd Pkts',
            'Flow Duration', 'Pkt Len Mean', 'Pkt Len Std', 'Pkt Len Var',
            'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min',
            'Fwd IAT Mean', 'Fwd IAT Std', 'Bwd IAT Mean', 'Bwd IAT Std'
        ]
        
        # TCP flag features (crucial for DoS detection)
        flag_features = [
            'SYN Flag Cnt', 'ACK Flag Cnt', 'FIN Flag Cnt', 'RST Flag Cnt',
            'PSH Flag Cnt', 'URG Flag Cnt'
        ]
        
        # Packet size features
        size_features = [
            'Fwd Pkt Len Max', 'Fwd Pkt Len Min', 'Fwd Pkt Len Mean', 'Fwd Pkt Len Std',
            'Bwd Pkt Len Max', 'Bwd Pkt Len Min', 'Bwd Pkt Len Mean', 'Bwd Pkt Len Std',
            'Pkt Size Avg', 'Down/Up Ratio'
        ]
        
        # Window and connection features
        connection_features = [
            'Init Fwd Win Byts', 'Init Bwd Win Byts', 'Fwd Act Data Pkts',
            'Active Mean', 'Active Std', 'Idle Mean', 'Idle Std'
        ]
        
        # Combine all feature sets
        selected_features = core_features + flag_features + size_features + connection_features + self.dos_features
        
        # Keep only features that exist in the dataset
        available_features = [f for f in selected_features if f in df.columns]
        
        print(f"Selected {len(available_features)} features for training")
        self.feature_columns = available_features
        
        return df[available_features + ['Label']]
    
    def preprocess_data(self, df):
        """Preprocess the selected data"""
        print("Preprocessing data...")
        
        # Separate features and labels
        X = df.drop('Label', axis=1)
        y = df['Label']
        
        # Handle any remaining infinite or NaN values
        X = X.replace([np.inf, -np.inf], np.nan)
        X = X.fillna(X.median())
        
        # Remove constant features
        constant_features = X.columns[X.std() == 0]
        if len(constant_features) > 0:
            print(f"Removing {len(constant_features)} constant features")
            X = X.drop(constant_features, axis=1)
            self.feature_columns = [f for f in self.feature_columns if f not in constant_features]
        
        # Encode labels
        y_encoded = self.label_encoder.fit_transform(y)
        
        print(f"Final feature count: {X.shape[1]}")
        print(f"Label encoding:")
        for i, label in enumerate(self.label_encoder.classes_):
            print(f"  {label}: {i}")
        
        return X, y_encoded, y
    
    def train_random_forest(self, X_train, y_train, X_test, y_test):
        """Train Random Forest classifier optimized for DoS detection"""
        print("\n" + "="*50)
        print("Training Random Forest Classifier")
        print("="*50)
        
        # Optimized parameters for DoS detection
        rf = RandomForestClassifier(
            n_estimators=300,
            max_depth=20,
            min_samples_split=2,
            min_samples_leaf=1,
            max_features='sqrt',
            random_state=42,
            class_weight='balanced',
            n_jobs=-1
        )
        
        print("Training Random Forest...")
        rf.fit(X_train, y_train)
        
        # Predictions
        y_pred = rf.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred, average='weighted')
        
        print(f"Random Forest Accuracy: {accuracy:.4f}")
        print(f"Random Forest F1-Score: {f1:.4f}")
        print("\nClassification Report:")
        print(classification_report(y_test, y_pred, target_names=self.label_encoder.classes_))
        
        # Feature importance
        feature_importance = pd.DataFrame({
            'feature': self.feature_columns,
            'importance': rf.feature_importances_
        }).sort_values('importance', ascending=False)
        
        print("\nTop 15 Most Important Features:")
        print(feature_importance.head(15))
        
        self.models['random_forest'] = rf
        return rf, accuracy, f1, feature_importance
    
    def train_gradient_boosting(self, X_train, y_train, X_test, y_test):
        """Train Gradient Boosting classifier"""
        print("\n" + "="*50)
        print("Training Gradient Boosting Classifier")
        print("="*50)
        
        gb = GradientBoostingClassifier(
            n_estimators=200,
            learning_rate=0.1,
            max_depth=8,
            subsample=0.9,
            random_state=42
        )
        
        print("Training Gradient Boosting...")
        gb.fit(X_train, y_train)
        
        # Predictions
        y_pred = gb.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred, average='weighted')
        
        print(f"Gradient Boosting Accuracy: {accuracy:.4f}")
        print(f"Gradient Boosting F1-Score: {f1:.4f}")
        print("\nClassification Report:")
        print(classification_report(y_test, y_pred, target_names=self.label_encoder.classes_))
        
        self.models['gradient_boosting'] = gb
        return gb, accuracy, f1
    
    def save_models(self, save_dir="e:/packet/dos_detection/models"):
        """Save all trained models and preprocessing objects"""
        print(f"\nSaving models to {save_dir}...")
        os.makedirs(save_dir, exist_ok=True)
        
        # Save models
        for model_name, model in self.models.items():
            model_path = f"{save_dir}/dos_{model_name}_model.pkl"
            joblib.dump(model, model_path)
            print(f"Saved {model_name} model to {model_path}")
        
        # Save scalers
        for scaler_name, scaler in self.scalers.items():
            scaler_path = f"{save_dir}/dos_{scaler_name}_scaler.pkl"
            joblib.dump(scaler, scaler_path)
            print(f"Saved {scaler_name} scaler to {scaler_path}")
        
        # Save preprocessing objects
        joblib.dump(self.label_encoder, f"{save_dir}/dos_label_encoder.pkl")
        joblib.dump(self.feature_columns, f"{save_dir}/dos_feature_columns.pkl")
        joblib.dump(self.dos_features, f"{save_dir}/dos_engineered_features.pkl")
        
        # Save metadata
        metadata = {
            'training_date': datetime.now().isoformat(),
            'models_trained': list(self.models.keys()),
            'feature_count': len(self.feature_columns),
            'dos_feature_count': len(self.dos_features),
            'classes': self.label_encoder.classes_.tolist(),
            'dataset_type': 'CIC-IDS2018_DoS_Simple'
        }
        
        import json
        with open(f"{save_dir}/training_metadata.json", 'w') as f:
            json.dump(metadata, f, indent=2)
        
        print("All models and metadata saved successfully!")
    
    def train_complete_pipeline(self, dataset_path):
        """Complete training pipeline for DoS detection"""
        print("Starting DoS Detection Training Pipeline (Simple Version)")
        print("="*60)
        
        # Load and preprocess
        df = self.load_and_preprocess_dataset(dataset_path)
        df_selected = self.select_features(df)
        X, y_encoded, y_original = self.preprocess_data(df_selected)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y_encoded, test_size=0.2, random_state=42, stratify=y_encoded
        )
        
        print(f"\nTraining set: {X_train.shape[0]} samples")
        print(f"Test set: {X_test.shape[0]} samples")
        
        results = {}
        
        # Train models
        try:
            rf_model, rf_acc, rf_f1, feature_importance = self.train_random_forest(X_train, y_train, X_test, y_test)
            results['random_forest'] = {'accuracy': rf_acc, 'f1_score': rf_f1}
        except Exception as e:
            print(f"Error training Random Forest: {e}")
        
        try:
            gb_model, gb_acc, gb_f1 = self.train_gradient_boosting(X_train, y_train, X_test, y_test)
            results['gradient_boosting'] = {'accuracy': gb_acc, 'f1_score': gb_f1}
        except Exception as e:
            print(f"Error training Gradient Boosting: {e}")
        
        # Print final results
        print("\n" + "="*60)
        print("FINAL RESULTS")
        print("="*60)
        for model_name, metrics in results.items():
            print(f"{model_name.upper()}:")
            print(f"  Accuracy: {metrics['accuracy']:.4f}")
            print(f"  F1-Score: {metrics['f1_score']:.4f}")
        
        if results:
            best_model = max(results, key=lambda x: results[x]['f1_score'])
            print(f"\nBest performing model: {best_model.upper()}")
            print(f"F1-Score: {results[best_model]['f1_score']:.4f}")
        
        # Save models
        self.save_models()
        
        print("\nDoS Detection Training Pipeline Completed Successfully!")
        return results

def main():
    """Main function to run the DoS training pipeline"""
    trainer = DoSModelTrainerSimple()
    
    dataset_path = input("Enter the path to your DoS dataset (CSV): ").strip()
    
    if not os.path.exists(dataset_path):
        print(f"Error: Dataset file not found at {dataset_path}")
        return
    
    try:
        results = trainer.train_complete_pipeline(dataset_path)
        print("\nTraining completed successfully!")
        print("Models saved and ready for deployment!")
    except Exception as e:
        print(f"Error during training: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()
