from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django.utils.decorators import method_decorator
from django.views import View
import json
import subprocess
import os
import signal
import threading
import sys
import time
import importlib
from .models import FlowResult
from .attack_simulator import AttackSimulator

# Try to import psutil, but make it optional
try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False


# Global variables to track processes
inference_process = None
attack_simulator = None
attack_simulation_thread = None


def _get_inference_prereq_errors():
    missing_modules = []
    for mod in ("joblib", "numpy", "pandas", "requests"):
        try:
            importlib.import_module(mod)
        except Exception:
            missing_modules.append(mod)

    # scapy import name differs from package name
    try:
        importlib.import_module("scapy.all")
    except Exception:
        missing_modules.append("scapy")

    script_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data', 'live_flow_inference.py')
    model_path = os.path.join(os.path.dirname(script_path), 'models', 'new.pkl')
    missing_files = []
    if not os.path.exists(model_path):
        missing_files.append(model_path)

    return missing_modules, missing_files


class AnomalyDashboardView(View):
    def get(self, request):
        # Get recent results for display
        recent_results = FlowResult.objects.all()[:50]
        
        # Check if inference process is running
        is_running = is_inference_running()
        
        context = {
            'results': recent_results,
            'is_running': is_running,
            'total_flows': FlowResult.objects.count(),
            'anomaly_count': FlowResult.objects.filter(is_anomaly=True).count(),
            'benign_count': FlowResult.objects.filter(is_anomaly=False).count(),
        }
        return render(request, 'anomly/dashboard.html', context)


@csrf_exempt
@require_http_methods(["POST"])
def start_inference(request):
    global inference_process
    
    try:
        if is_inference_running():
            return JsonResponse({
                'status': 'error',
                'message': 'Inference is already running'
            })
        
        missing_modules, missing_files = _get_inference_prereq_errors()
        if missing_modules or missing_files:
            msg_parts = []
            if missing_modules:
                msg_parts.append("Missing Python packages: " + ", ".join(missing_modules))
            if missing_files:
                msg_parts.append("Missing files: " + ", ".join(missing_files))
            return JsonResponse({
                'status': 'error',
                'message': " | ".join(msg_parts)
            })

        # Path to the live flow inference script
        script_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data', 'live_flow_inference.py')
        
        # Start the inference process with the same interpreter as Django
        inference_process = subprocess.Popen(
            [sys.executable, script_path],
            cwd=os.path.dirname(script_path),
            stdout=None,
            stderr=None
        )

        # If the process crashes immediately (missing deps, permissions, etc.), report it.
        time.sleep(0.6)
        if inference_process.poll() is not None:
            inference_process = None
            return JsonResponse({
                'status': 'error',
                'message': 'Inference process exited immediately. Check the server console for the error.'
            })
        
        return JsonResponse({
            'status': 'success',
            'message': 'Live flow inference started',
            'pid': inference_process.pid
        })
        
    except Exception as e:
        return JsonResponse({
            'status': 'error',
            'message': f'Failed to start inference: {str(e)}'
        })


@csrf_exempt
@require_http_methods(["POST"])
def stop_inference(request):
    global inference_process
    
    try:
        if not is_inference_running():
            return JsonResponse({
                'status': 'error',
                'message': 'No inference process is running'
            })
        
        # Kill the process
        if inference_process:
            inference_process.terminate()
            inference_process.wait(timeout=5)
            inference_process = None
        
        # Also kill any python processes running live_flow_inference.py
        if HAS_PSUTIL:
            for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
                try:
                    if proc.info['name'] == 'python.exe' or proc.info['name'] == 'python':
                        cmdline = proc.info['cmdline']
                        if cmdline and 'live_flow_inference.py' in ' '.join(cmdline):
                            proc.terminate()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        else:
            # Fallback (Windows): kill only the tracked PID if available
            try:
                if inference_process and inference_process.pid:
                    subprocess.run(['taskkill', '/F', '/PID', str(inference_process.pid)], capture_output=True)
            except Exception:
                pass
        
        return JsonResponse({
            'status': 'success',
            'message': 'Live flow inference stopped'
        })
        
    except Exception as e:
        return JsonResponse({
            'status': 'error',
            'message': f'Failed to stop inference: {str(e)}'
        })


@csrf_exempt
@require_http_methods(["POST"])
def create_alert(request):
    """API endpoint to receive ML inference results from live_flow_inference.py"""
    try:
        data = json.loads(request.body)
        
        # Create FlowResult from the received data
        flow_result = FlowResult.objects.create(
            src_ip=data['src_ip'],
            dst_ip=data['dst_ip'],
            src_port=data['src_port'],
            dst_port=data['dst_port'],
            protocol=data['protocol'],
            predicted_attack=data['predicted_attack'],
            confidence=data['confidence'],
            duration=data['duration'],
            total_packets=data['total_packets'],
            total_bytes=data['total_bytes'],
            top_predictions=data.get('top_predictions', []),
            is_anomaly=data['predicted_attack'].lower() not in ['benign', 'normal']
        )
        
        return JsonResponse({
            'status': 'success',
            'message': 'Alert created successfully',
            'id': flow_result.id
        })
        
    except Exception as e:
        return JsonResponse({
            'status': 'error',
            'message': f'Failed to create alert: {str(e)}'
        }, status=400)


@require_http_methods(["GET"])
def get_results_api(request):
    """API endpoint to get recent results for real-time updates"""
    try:
        limit = int(request.GET.get('limit', 50))
        results = FlowResult.objects.all()[:limit]
        
        data = []
        for result in results:
            data.append({
                'id': result.id,
                'timestamp': result.timestamp.isoformat(),
                'src_ip': result.src_ip,
                'dst_ip': result.dst_ip,
                'src_port': result.src_port,
                'dst_port': result.dst_port,
                'protocol': result.protocol,
                'predicted_attack': result.predicted_attack,
                'confidence': result.confidence,
                'is_anomaly': result.is_anomaly,
                'duration': result.duration,
                'total_packets': result.total_packets,
                'total_bytes': result.total_bytes,
                'top_predictions': result.top_predictions
            })
        
        return JsonResponse({
            'status': 'success',
            'results': data,
            'total_count': FlowResult.objects.count()
        })
        
    except Exception as e:
        return JsonResponse({
            'status': 'error',
            'message': f'Failed to get results: {str(e)}'
        }, status=400)


def is_inference_running():
    """Check if the live flow inference process is running"""
    global inference_process
    
    # Check our tracked process
    if inference_process and inference_process.poll() is None:
        return True
    
    # Check for any python process running live_flow_inference.py
    if HAS_PSUTIL:
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            try:
                if proc.info['name'] == 'python.exe' or proc.info['name'] == 'python':
                    cmdline = proc.info['cmdline']
                    if cmdline and 'live_flow_inference.py' in ' '.join(cmdline):
                        return True
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    else:
        # Fallback (Windows): avoid false positives from just "python.exe" existing.
        # Without psutil we can't reliably inspect cmdlines, so only trust the tracked pid.
        return False
    
    return False


@require_http_methods(["GET"])
def status_api(request):
    """API endpoint to check inference status"""
    return JsonResponse({
        'is_running': is_inference_running(),
        'total_flows': FlowResult.objects.count(),
        'anomaly_count': FlowResult.objects.filter(is_anomaly=True).count(),
        'benign_count': FlowResult.objects.filter(is_anomaly=False).count(),
    })


@csrf_exempt
@require_http_methods(["POST"])
def simulate_dos_attack(request):
    """API endpoint to trigger DoS attack simulation"""
    try:
        data = json.loads(request.body) if request.body else {}
        attack_type = data.get('attack_type', 'random')
        
        # Import and run DoS simulator
        import sys
        import os
        
        # Add project root to path
        project_root = os.path.dirname(os.path.dirname(__file__))
        if project_root not in sys.path:
            sys.path.append(project_root)
        
        # Import the DoS simulator
        from simulate_dos_attack import DoSAttackSimulator
        
        simulator = DoSAttackSimulator()
        
        # Load dataset
        if not simulator.load_dos_dataset():
            return JsonResponse({
                'status': 'error',
                'message': 'Failed to load DoS dataset. Please run extract_dos.py first.'
            })
        
        # Simulate attack
        if attack_type == 'random':
            success = simulator.simulate_dos_attack()
        else:
            success = simulator.simulate_dos_attack(attack_type)
        
        if success:
            return JsonResponse({
                'status': 'success',
                'message': f'DoS attack simulated successfully',
                'attack_type': attack_type,
                'simulation_count': simulator.simulation_count
            })
        else:
            return JsonResponse({
                'status': 'error',
                'message': 'Failed to simulate DoS attack'
            })
            
    except Exception as e:
        return JsonResponse({
            'status': 'error',
            'message': f'DoS simulation error: {str(e)}'
        }, status=400)


@csrf_exempt
@require_http_methods(["GET"])
def get_dos_attack_types(request):
    """API endpoint to get available DoS attack types"""
    try:
        import sys
        import os
        
        # Add project root to path
        project_root = os.path.dirname(os.path.dirname(__file__))
        if project_root not in sys.path:
            sys.path.append(project_root)
        
        from simulate_dos_attack import DoSAttackSimulator
        
        simulator = DoSAttackSimulator()
        
        if not simulator.load_dos_dataset():
            return JsonResponse({
                'status': 'error',
                'message': 'DoS dataset not available'
            })
        
        attack_types = []
        for attack_type, template in simulator.attack_templates.items():
            attack_types.append({
                'name': attack_type,
                'sample_count': template['sample_count'],
                'avg_packets_per_sec': round(template['avg_packets_per_sec'], 2),
                'avg_bytes_per_sec': round(template['avg_bytes_per_sec'], 2)
            })
        
        return JsonResponse({
            'status': 'success',
            'attack_types': attack_types
        })
        
    except Exception as e:
        return JsonResponse({
            'status': 'error',
            'message': f'Error getting DoS attack types: {str(e)}'
        }, status=400)


@csrf_exempt
@require_http_methods(["POST"])
def reset_data(request):
    """API endpoint to reset all anomaly detection data"""
    try:
        # Delete all FlowResult records
        deleted_count = FlowResult.objects.all().delete()[0]
        
        return JsonResponse({
            'status': 'success',
            'message': f'Successfully deleted {deleted_count} flow results. All data has been reset.',
            'deleted_count': deleted_count
        })
    except Exception as e:
        return JsonResponse({
            'status': 'error',
            'message': f'Failed to reset data: {str(e)}'
        }, status=500)


# Attack Simulation Views
@csrf_exempt
@require_http_methods(["POST"])
def start_attack_simulation(request):
    """Start attack simulation"""
    global attack_simulator, attack_simulation_thread
    
    try:
        data = json.loads(request.body) if request.body else {}
        
        # Check if simulation is already running
        if attack_simulation_thread and attack_simulation_thread.is_alive():
            return JsonResponse({
                'status': 'error',
                'message': 'Attack simulation is already running'
            })
        
        # Initialize simulator if not exists
        if attack_simulator is None:
            attack_simulator = AttackSimulator()
        
        # Get parameters
        duration = int(data.get('duration', 60))
        attack_types = data.get('attack_types', None)
        interval_min = float(data.get('interval_min', 2))
        interval_max = float(data.get('interval_max', 8))
        
        # Validate attack types
        if attack_types:
            invalid_types = [t for t in attack_types if t not in attack_simulator.attack_types]
            if invalid_types:
                return JsonResponse({
                    'status': 'error',
                    'message': f'Invalid attack types: {invalid_types}'
                })
        
        # Start simulation in background thread
        def run_simulation():
            attack_simulator.simulate_attack_sequence(
                duration=duration,
                attack_types=attack_types,
                interval_range=(interval_min, interval_max)
            )
        
        attack_simulation_thread = threading.Thread(target=run_simulation, daemon=True)
        attack_simulation_thread.start()
        
        return JsonResponse({
            'status': 'success',
            'message': f'Attack simulation started for {duration} seconds',
            'duration': duration,
            'attack_types': attack_types or attack_simulator.attack_types,
            'interval_range': [interval_min, interval_max]
        })
        
    except Exception as e:
        return JsonResponse({
            'status': 'error',
            'message': f'Failed to start attack simulation: {str(e)}'
        })


@csrf_exempt
@require_http_methods(["POST"])
def stop_attack_simulation(request):
    """Stop attack simulation"""
    global attack_simulator, attack_simulation_thread
    
    try:
        if attack_simulator and attack_simulator.is_running:
            attack_simulator.stop_simulation()
            return JsonResponse({
                'status': 'success',
                'message': 'Attack simulation stopped'
            })
        else:
            return JsonResponse({
                'status': 'error',
                'message': 'No attack simulation is running'
            })
            
    except Exception as e:
        return JsonResponse({
            'status': 'error',
            'message': f'Failed to stop attack simulation: {str(e)}'
        })


@csrf_exempt
@require_http_methods(["POST"])
def simulate_single_attack(request):
    """Simulate a single attack"""
    global attack_simulator
    
    try:
        data = json.loads(request.body) if request.body else {}
        attack_type = data.get('attack_type', None)
        
        # Initialize simulator if not exists
        if attack_simulator is None:
            attack_simulator = AttackSimulator()
        
        # Validate attack type
        if attack_type and attack_type not in attack_simulator.attack_types:
            return JsonResponse({
                'status': 'error',
                'message': f'Invalid attack type: {attack_type}'
            })
        
        # Simulate attack
        success = attack_simulator.simulate_single_attack(attack_type)
        
        if success:
            return JsonResponse({
                'status': 'success',
                'message': f'Successfully simulated {attack_type or "random"} attack'
            })
        else:
            return JsonResponse({
                'status': 'error',
                'message': 'Failed to simulate attack'
            })
            
    except Exception as e:
        return JsonResponse({
            'status': 'error',
            'message': f'Failed to simulate attack: {str(e)}'
        })


@require_http_methods(["GET"])
def get_attack_types(request):
    """Get available attack types"""
    global attack_simulator
    
    try:
        # Initialize simulator if not exists
        if attack_simulator is None:
            attack_simulator = AttackSimulator()
        
        # Get attack type counts
        attack_counts = attack_simulator.attack_data['label'].value_counts().to_dict()
        
        return JsonResponse({
            'status': 'success',
            'attack_types': attack_simulator.attack_types,
            'attack_counts': attack_counts,
            'total_samples': len(attack_simulator.attack_data)
        })
        
    except Exception as e:
        return JsonResponse({
            'status': 'error',
            'message': f'Failed to get attack types: {str(e)}'
        })


@require_http_methods(["GET"])
def attack_simulation_status(request):
    """Get attack simulation status"""
    global attack_simulator, attack_simulation_thread
    
    is_running = (attack_simulation_thread and attack_simulation_thread.is_alive() and 
                  attack_simulator and attack_simulator.is_running)
    
    return JsonResponse({
        'is_running': is_running,
        'has_simulator': attack_simulator is not None,
        'thread_alive': attack_simulation_thread.is_alive() if attack_simulation_thread else False
    })
