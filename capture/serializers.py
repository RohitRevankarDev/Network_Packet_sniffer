# capture/serializers.py
from rest_framework import serializers
from .models import Packet

class PacketSerializer(serializers.ModelSerializer):
    class Meta:
        model = Packet
        fields = [
            "id","timestamp","src_ip","dst_ip","src_port","dst_port",
            "protocol","length","summary",
            # new geo fields
            "lat","lon","city","country","is_blacklisted",
        ]
