from django.urls import path
from . import views

app_name = 'anomly'

urlpatterns = [
    # Main dashboard
    path('', views.AnomalyDashboardView.as_view(), name='dashboard'),
    
    # Control endpoints
    path('start/', views.start_inference, name='start_inference'),
    path('stop/', views.stop_inference, name='stop_inference'),
    path('reset/', views.reset_data, name='reset_data'),
    
    # API endpoints
    path('api/alerts/create/', views.create_alert, name='create_alert'),
    path('api/results/', views.get_results_api, name='get_results'),
    path('api/status/', views.status_api, name='status'),
    
    # Attack simulation endpoints (Brute Force)
    path('attack/start/', views.start_attack_simulation, name='start_attack_simulation'),
    path('attack/stop/', views.stop_attack_simulation, name='stop_attack_simulation'),
    path('attack/single/', views.simulate_single_attack, name='simulate_single_attack'),
    path('attack/types/', views.get_attack_types, name='get_attack_types'),
    path('attack/status/', views.attack_simulation_status, name='attack_simulation_status'),
    
    # DoS attack simulation endpoints
    path('dos/simulate/', views.simulate_dos_attack, name='simulate_dos_attack'),
    path('dos/types/', views.get_dos_attack_types, name='get_dos_attack_types'),
]
