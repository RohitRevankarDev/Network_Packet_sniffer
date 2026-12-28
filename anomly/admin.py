from django.contrib import admin
from .models import FlowResult

@admin.register(FlowResult)
class FlowResultAdmin(admin.ModelAdmin):
    list_display = ['timestamp', 'src_ip', 'dst_ip', 'predicted_attack', 'confidence', 'is_anomaly']
    list_filter = ['predicted_attack', 'is_anomaly', 'timestamp']
    search_fields = ['src_ip', 'dst_ip', 'predicted_attack']
    readonly_fields = ['timestamp']
