from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from .models import ClipboardLog, DLPPolicy
import json
import base64
from pathlib import Path
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.backends import default_backend
import time
from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.db.models import Count
from django.db.models import Count, Avg, Q
from django.utils import timezone
from datetime import timedelta


def admin_stats(request):
    """Lightweight JSON endpoint for the admin nav block-counter badge."""
    today_start = timezone.now().replace(hour=0, minute=0, second=0, microsecond=0)
    today_blocked  = ClipboardLog.objects.filter(action_status='BLOCKED', timestamp__gte=today_start).count()
    total_blocked  = ClipboardLog.objects.filter(action_status='BLOCKED').count()
    return JsonResponse({'today_blocked': today_blocked, 'total_blocked': total_blocked})


def analytics_dashboard(request):
    """Analytics dashboard with charts and statistics"""
    
    # Date range: last 30 days for trend
    end_date = timezone.now()
    start_date = end_date - timedelta(days=30)
    
    # Basic counts
    total_logs = ClipboardLog.objects.count()
    blocked_logs = ClipboardLog.objects.filter(action_status='BLOCKED').count()
    allowed_logs = ClipboardLog.objects.filter(action_status='ALLOWED').count()
    warned_logs = ClipboardLog.objects.filter(action_status='WARNED').count()
    
    # Severity distribution
    severity_categories = {
        'LOW': ClipboardLog.objects.filter(severity_score__lt=0.3).count(),
        'MEDIUM': ClipboardLog.objects.filter(severity_score__gte=0.3, severity_score__lt=0.6).count(),
        'HIGH': ClipboardLog.objects.filter(severity_score__gte=0.6, severity_score__lt=0.8).count(),
        'CRITICAL': ClipboardLog.objects.filter(severity_score__gte=0.8).count(),
    }
    
    # Top source applications
    top_sources = list(ClipboardLog.objects.values('source_app')
                       .annotate(count=Count('id'))
                       .order_by('-count')[:5])
    
    # Top systems
    top_systems = list(ClipboardLog.objects.values('system_name')
                       .annotate(count=Count('id'))
                       .order_by('-count')[:5])
    
    # Daily timeline (last 30 days)
    daily_counts = []
    for i in range(30, -1, -1):
        day = end_date - timedelta(days=i)
        next_day = day + timedelta(days=1)
        count = ClipboardLog.objects.filter(timestamp__gte=day, timestamp__lt=next_day).count()
        daily_counts.append({
            'date': day.strftime('%Y-%m-%d'),
            'count': count
        })
    
    # Severity over time (optional: average severity per day)
    severity_timeline = []
    for i in range(30, -1, -1):
        day = end_date - timedelta(days=i)
        next_day = day + timedelta(days=1)
        avg_sev = ClipboardLog.objects.filter(timestamp__gte=day, timestamp__lt=next_day).aggregate(Avg('severity_score'))['severity_score__avg'] or 0
        severity_timeline.append({
            'date': day.strftime('%Y-%m-%d'),
            'avg_severity': avg_sev
        })
    
    # Action distribution for pie chart
    action_distribution = {
        'ALLOWED': allowed_logs,
        'WARNED': warned_logs,
        'BLOCKED': blocked_logs,
    }
    
    # Prepare data for charts in JSON format
    chart_data = {
        'daily_counts': daily_counts,
        'severity_timeline': severity_timeline,
        'top_sources': top_sources,
        'top_systems': top_systems,
        'severity_categories': severity_categories,
        'action_distribution': action_distribution,
        'total_logs': total_logs,
        'blocked_logs': blocked_logs,
        'allowed_logs': allowed_logs,
        'warned_logs': warned_logs,
    }
    
    context = {
        'chart_data': chart_data,
    }
    return render(request, 'analytics.html', context)

def home_view(request):
    """Renders the beautiful landing page"""
    blocked_logs = ClipboardLog.objects.filter(action_status='BLOCKED').count()
    return render(request, 'home.html', {'blocked_logs': blocked_logs})

# ==========================================
# POLICY MANAGEMENT VIEWS
# ==========================================
 
def policy_list(request):
    """Render the policy management page with all policies"""
    policies = DLPPolicy.objects.all().order_by('-priority', '-created_at')
    
    context = {
        'policies': policies,
        'category_choices': DLPPolicy.CATEGORY_CHOICES,
        'action_choices': DLPPolicy.ACTION_CHOICES,
    }
    return render(request, 'policies.html', context)
 
 
@csrf_exempt
def policy_create(request):
    """Create a new DLP policy via POST"""
    if request.method != 'POST':
        return JsonResponse({'error': 'POST required'}, status=405)
 
    try:
        name = request.POST.get('name', '').strip()
        description = request.POST.get('description', '').strip()
        category = request.POST.get('category', 'FINANCIAL')
        action = request.POST.get('action', 'BLOCK')
        blocked_destinations = request.POST.get('blocked_destinations', '').strip()
        allowed_sources = request.POST.get('allowed_sources', '').strip()
        min_severity = float(request.POST.get('min_severity', 0.5))
        priority = int(request.POST.get('priority', 10))
 
        if not name:
            return JsonResponse({'error': 'Policy name is required'}, status=400)
 
        if DLPPolicy.objects.filter(name=name).exists():
            return JsonResponse({'error': f'Policy "{name}" already exists'}, status=400)
 
        policy = DLPPolicy.objects.create(
            name=name,
            description=description,
            category=category,
            action=action,
            blocked_destinations=blocked_destinations,
            allowed_sources=allowed_sources,
            min_severity=min_severity,
            priority=priority,
            is_enabled=True,
        )
 
        return JsonResponse({
            'status': 'success',
            'policy_id': policy.id,
            'message': f'Policy "{name}" created successfully'
        }, status=201)
 
    except ValueError as e:
        return JsonResponse({'error': f'Invalid value: {e}'}, status=400)
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)
 
 
@csrf_exempt
def policy_toggle(request, pk):
    """Toggle a policy's enabled/disabled state"""
    if request.method != 'POST':
        return JsonResponse({'error': 'POST required'}, status=405)
 
    try:
        policy = DLPPolicy.objects.get(pk=pk)
        policy.is_enabled = not policy.is_enabled
        policy.save()
        return JsonResponse({
            'status': 'success',
            'is_enabled': policy.is_enabled,
            'message': f'Policy "{policy.name}" {"enabled" if policy.is_enabled else "disabled"}'
        })
    except DLPPolicy.DoesNotExist:
        return JsonResponse({'error': 'Policy not found'}, status=404)
 
 
@csrf_exempt
def policy_delete(request, pk):
    """Delete a policy"""
    if request.method != 'POST':
        return JsonResponse({'error': 'POST required'}, status=405)
 
    try:
        policy = DLPPolicy.objects.get(pk=pk)
        name = policy.name
        policy.delete()
        return JsonResponse({
            'status': 'success',
            'message': f'Policy "{name}" deleted'
        })
    except DLPPolicy.DoesNotExist:
        return JsonResponse({'error': 'Policy not found'}, status=404)
 
 
# ==========================================
# RSA KEY LOADING
# ==========================================
seen_nonces=set()


def load_django_private_key():
    """Load Django's private key for decrypting session keys"""
    try:
        key_path = Path("keys/django_private.pem")
        with open(key_path, "rb") as f:
            private_key = serialization.load_pem_private_key(
                f.read(),
                password=None,
                backend=default_backend()
            )
        print(" Django private key loaded")
        return private_key
    except Exception as e:
        print(f" Failed to load Django private key: {e}")
        return None


def load_agent_public_key():
    """Load Agent's public key for verifying signatures"""
    try:
        key_path = Path("keys/agent_public.pem")
        with open(key_path, "rb") as f:
            public_key = serialization.load_pem_public_key(
                f.read(),
                backend=default_backend()
            )
        print(" Agent public key loaded")
        return public_key
    except Exception as e:
        print(f" Failed to load Agent public key: {e}")
        return None


# Load keys at startup
DJANGO_PRIVATE_KEY = load_django_private_key()
AGENT_PUBLIC_KEY = load_agent_public_key()


# ===== API ENDPOINT WITH HYBRID DECRYPTION =====

@csrf_exempt
def log_clipboard(request):
    """
    API endpoint for receiving encrypted clipboard logs
    
    Process:
    1. Decrypt session key (RSA)
    2. Decrypt payload (Fernet)
    3. Verify signature
    4. Save to database
    """
    
    if request.method != "POST":
        return JsonResponse({"error": "Only POST allowed"}, status=405)
    
    try:
        # Parse request
        data = json.loads(request.body)
        
        encrypted_session_key = data.get("encrypted_session_key")
        encrypted_payload = data.get("encrypted_payload")
        signature = data.get("signature")
        sender = data.get("sender", "Unknown")
        
        print(f"\n Encrypted payload received from: {sender}")
        
        # Check if keys are loaded
        if not DJANGO_PRIVATE_KEY or not AGENT_PUBLIC_KEY:
            return JsonResponse({
                "error": "RSA keys not loaded - run generate_keys.py"
            }, status=500)
        
        # ===== STEP 1: Decrypt Session Key (RSA) =====
        try:
            session_key_bytes = base64.b64decode(encrypted_session_key)
            
            # Decrypt with Django's private key
            session_key = DJANGO_PRIVATE_KEY.decrypt(
                session_key_bytes,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            print(f" Session key decrypted")
        
        except Exception as e:
            print(f" Session key decryption failed: {e}")
            return JsonResponse({"error": "Session key decryption failed"}, status=400)
        
        # ===== STEP 2: Decrypt Payload (Fernet) =====
        try:
            encrypted_payload_bytes = base64.b64decode(encrypted_payload)
            
            # Create Fernet cipher with session key
            cipher = Fernet(session_key)
            
            # Decrypt payload
            payload_bytes = cipher.decrypt(encrypted_payload_bytes)
            
            print(f" Payload decrypted successfully")
        
        except Exception as e:
            print(f" Payload decryption failed: {e}")
            return JsonResponse({"error": "Payload decryption failed"}, status=400)
        
        # ===== STEP 3: Verify Signature =====
        signature_valid = False
        try:
            signature_bytes = base64.b64decode(signature)
            
            # Verify signature with Agent's public key
            AGENT_PUBLIC_KEY.verify(
                signature_bytes,
                payload_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            
            print(f" Signature verified - payload authentic")
            signature_valid = True
        
        except Exception as e:
            print(f" Signature verification failed: {e}")
            signature_valid = False
        
        # Parse payload
        payload = json.loads(payload_bytes.decode('utf-8'))

        payload_time = payload.get("timestamp", 0)
        current_time = time.time()
        
        if current_time - payload_time > 60:
            print(f" REPLAY ATTACK BLOCKED! Payload is {current_time - payload_time:.0f} seconds old.")
            return JsonResponse({"error": "Timestamp expired. Possible replay attack."}, status=400)

        # 2. Nonce Verification (Reject duplicates)
        nonce = payload.get("nonce")
        if nonce:
            if nonce in seen_nonces:
                print(f" REPLAY ATTACK BLOCKED! Duplicate nonce '{nonce}' detected.")
                return JsonResponse({"error": "Duplicate request. Possible replay attack."}, status=400)
            
            seen_nonces.add(nonce)
            
            # Simple cleanup so RAM doesn't overflow over time
            if len(seen_nonces) > 10000:
                seen_nonces.clear() 
        else:
            print(" Warning: Payload did not contain a nonce.")
        
        # ===== STEP 4: Extract Data =====
        hostname = payload.get("hostname", "Unknown")
        source_app = payload.get("sapp", "Unknown")
        copied_text = payload.get("data", "")
        dest_app = payload.get("dapp", "Unknown")
        
        # Get security analysis from payload
        severity_score = payload.get("severity_score", 0.0)
        action_status = payload.get("action_status", "ALLOWED")
        policy_applied = payload.get("policy_applied") # updated
        
        # ===== STEP 5: Save to Database =====
        log = ClipboardLog.objects.create(
            system_name=hostname,
            source_app=source_app,
            destination_app=dest_app,
            copied_text=copied_text,
            severity_score=severity_score,
            action_status=action_status,
            policy_applied=policy_applied, # updated
            is_encrypted=True,
            encryption_algorithm="Hybrid RSA-2048 + Fernet",
            signature_verified=signature_valid,
        )
        
        print(f" Log saved: ID={log.id}")
        print(f"   Severity: {severity_score}, Action: {action_status}")
        print(f"   Encrypted: True, Verified: {signature_valid}\n")
        
        return JsonResponse({
            "status": "success",
            "log_id": log.id,
            "encrypted": True,
            "verified": signature_valid,
            "action_status": action_status
        }, status=201)
    
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON"}, status=400)
    
    except Exception as e:
        print(f" Error saving log: {e}")
        import traceback
        traceback.print_exc()
        return JsonResponse({"error": str(e)}, status=500)