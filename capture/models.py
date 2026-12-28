from django.db import models
import uuid

class Packet(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    timestamp = models.DateTimeField(auto_now_add=True)
    src_ip = models.CharField(max_length=45)
    dst_ip = models.CharField(max_length=45)
    src_port = models.IntegerField(null=True, blank=True)
    dst_port = models.IntegerField(null=True, blank=True)
    protocol = models.CharField(max_length=10, blank=True)
    length = models.IntegerField(null=True, blank=True)
    summary = models.TextField(blank=True)

    # 👇 New fields
    ttl = models.IntegerField(null=True, blank=True)
    ip_version = models.IntegerField(null=True, blank=True)
    tcp_flags = models.CharField(max_length=50, blank=True)
    payload_preview = models.CharField(max_length=200, blank=True)
    country = models.CharField(max_length=100, blank=True)
    organization = models.CharField(max_length=200, blank=True)

    def __str__(self):
        return f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} ({self.protocol})"

# capture/models.py
from django.db import models
import uuid

class Packet(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    timestamp = models.DateTimeField(auto_now_add=True)
    src_ip = models.CharField(max_length=45)
    dst_ip = models.CharField(max_length=45)
    src_port = models.IntegerField(null=True, blank=True)
    dst_port = models.IntegerField(null=True, blank=True)
    protocol = models.CharField(max_length=10, blank=True)
    length = models.IntegerField(null=True, blank=True)
    summary = models.TextField(blank=True)

    ttl = models.IntegerField(null=True, blank=True)
    ip_version = models.IntegerField(null=True, blank=True)
    tcp_flags = models.CharField(max_length=50, blank=True, null=True)
    payload_preview = models.TextField(blank=True, null=True)

    country = models.CharField(max_length=100, null=True, blank=True)
    organization = models.CharField(max_length=200, null=True, blank=True)

    # NEW geo fields
    lat = models.FloatField(blank=True, null=True)
    lon = models.FloatField(blank=True, null=True)
    city = models.CharField(max_length=100, blank=True, null=True)
    is_blacklisted = models.BooleanField(default=False)

    def __str__(self):
        return f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} ({self.protocol})"
