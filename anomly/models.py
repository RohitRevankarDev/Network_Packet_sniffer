from django.db import models
import json


class FlowResult(models.Model):
    # Flow identification
    src_ip = models.GenericIPAddressField()
    dst_ip = models.GenericIPAddressField()
    src_port = models.IntegerField()
    dst_port = models.IntegerField()
    protocol = models.CharField(max_length=10)
    
    # ML prediction results
    predicted_attack = models.CharField(max_length=100)
    confidence = models.FloatField()
    is_anomaly = models.BooleanField(default=False)
    
    # Flow statistics
    duration = models.FloatField()
    total_packets = models.IntegerField()
    total_bytes = models.IntegerField()
    
    # Top predictions (stored as JSON)
    top_predictions = models.JSONField(default=list)
    
    # Metadata
    timestamp = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ['-timestamp']
    
    def __str__(self):
        return f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} | {self.predicted_attack}"
    
    @property
    def is_benign(self):
        return self.predicted_attack.lower() in ['benign', 'normal']
    
    @property
    def attack_category(self):
        """Categorize the attack type"""
        attack = self.predicted_attack.lower()
        if 'brute' in attack or 'bruteforce' in attack:
            return 'Brute Force'
        elif 'dos' in attack or 'ddos' in attack or 'flood' in attack or 'slowloris' in attack:
            return 'DoS Attack'
        elif attack in ['benign', 'normal']:
            return 'Normal'
        else:
            return 'Other Attack'
    
    @property
    def severity_level(self):
        """Determine attack severity"""
        if self.is_benign:
            return 'Low'
        elif self.confidence >= 0.9:
            return 'Critical'
        elif self.confidence >= 0.7:
            return 'High'
        elif self.confidence >= 0.5:
            return 'Medium'
        else:
            return 'Low'
    
    @property
    def attack_icon(self):
        """Get icon for attack type"""
        category = self.attack_category
        if category == 'Brute Force':
            return 'fas fa-key'
        elif category == 'DoS Attack':
            return 'fas fa-bomb'
        elif category == 'Normal':
            return 'fas fa-check-circle'
        else:
            return 'fas fa-exclamation-triangle'
