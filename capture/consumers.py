from channels.generic.websocket import AsyncWebsocketConsumer
import json

class LivePacketConsumer(AsyncWebsocketConsumer):
    async def connect(self):
        await self.channel_layer.group_add("live_packets", self.channel_name)
        await self.accept()

    async def disconnect(self, close_code):
        await self.channel_layer.group_discard("live_packets", self.channel_name)

    # Handler name must match "type" used in group_send, e.g. "new.packet"
    async def new_packet(self, event):
        await self.send(text_data=json.dumps({
            "type": "packet",
            "packet": event["packet"]
        }))
