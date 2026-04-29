from rest_framework.decorators import api_view
from rest_framework.response import Response
from django.contrib.auth import authenticate, get_user_model
from django.utils import timezone
from datetime import timedelta
import random

from .models import LoginAttempt, Device, OTP, BlockedIP

User = get_user_model()

# -----------------------------------
# Helper Functions
# -----------------------------------

def get_client_ip(request):
    return request.META.get('REMOTE_ADDR')


def get_device_info(request):
    user_agent = request.META.get('HTTP_USER_AGENT', '')

    if "Windows" in user_agent:
        os = "Windows"
    elif "Mac" in user_agent:
        os = "Mac"
    else:
        os = "Other"

    if "Chrome" in user_agent:
        browser = "Chrome"
    elif "Firefox" in user_agent:
        browser = "Firefox"
    else:
        browser = "Other"

    return f"{browser} on {os}"


def generate_otp():
    return str(random.randint(100000, 999999))


def calculate_risk(user, ip, device_info):
    risk = 0

    last_attempt = LoginAttempt.objects.filter(user=user).order_by('-timestamp').first()

    if last_attempt and last_attempt.ip_address != ip:
        risk += 30

    if not Device.objects.filter(user=user, device_name=device_info).exists():
        risk += 30

    failed_attempts = LoginAttempt.objects.filter(user=user, status='fail').count()
    if failed_attempts > 3:
        risk += 40

    return risk


# -----------------------------------
# Signup API
# -----------------------------------

from .serializers import UserSerializer

@api_view(['POST'])
def signup(request):
    serializer = UserSerializer(data=request.data)

    if serializer.is_valid():
        serializer.save()
        return Response({"message": "User created successfully"})

    return Response(serializer.errors)


# -----------------------------------
# Login API (with risk + OTP + blocking)
# -----------------------------------

@api_view(['POST'])
def login(request):
    username = request.data.get("username")
    password = request.data.get("password")

    ip = get_client_ip(request)
    device_info = get_device_info(request)

    # 🔴 Check if IP is blocked
    blocked = BlockedIP.objects.filter(
        ip_address=ip,
        blocked_until__gt=timezone.now()
    ).exists()

    if blocked:
        return Response({"message": "Your IP is temporarily blocked"})

    user = authenticate(username=username, password=password)

    # -----------------------
    # VALID USER
    # -----------------------
    if user:
        risk = calculate_risk(user, ip, device_info)

        # 🔴 HIGH RISK → BLOCK LOGIN
        if risk >= 60:
            LoginAttempt.objects.create(
                user=user,
                ip_address=ip,
                device=device_info,
                status='blocked',
                risk_score=risk
            )
            return Response({
                "message": "Login blocked due to high risk",
                "risk": risk
            })

        # 🟡 MEDIUM RISK → OTP REQUIRED
        elif risk >= 30:
            otp_code = generate_otp()
            OTP.objects.create(user=user, code=otp_code)

            print("OTP:", otp_code)  # for testing

            return Response({
                "message": "OTP required",
                "otp": otp_code
            })

        # 🟢 LOW RISK → LOGIN SUCCESS
        else:
            if not Device.objects.filter(user=user, device_name=device_info).exists():
                Device.objects.create(
                    user=user,
                    device_name=device_info,
                    browser=device_info.split(" ")[0],
                    os=device_info.split(" ")[-1]
                )

            LoginAttempt.objects.create(
                user=user,
                ip_address=ip,
                device=device_info,
                status='success',
                risk_score=risk
            )

            return Response({
                "message": "Login successful",
                "risk": risk
            })

    # -----------------------
    # INVALID USER (FAILED LOGIN)
    # -----------------------
    else:
        LoginAttempt.objects.create(
            user=None,
            ip_address=ip,
            device=device_info,
            status='fail',
            risk_score=0
        )

        failed_count = LoginAttempt.objects.filter(
            ip_address=ip,
            status='fail'
        ).count()

        # 🔴 BLOCK IP AFTER TOO MANY FAILURES
        if failed_count >= 5:
            BlockedIP.objects.create(
                ip_address=ip,
                reason="Too many failed attempts",
                blocked_until=timezone.now() + timedelta(minutes=10)
            )

            return Response({
                "message": "Too many failed attempts. IP blocked for 10 minutes."
            })

        return Response({"message": "Invalid credentials"})


# -----------------------------------
# Verify OTP API
# -----------------------------------

@api_view(['POST'])
def verify_otp(request):
    username = request.data.get("username")
    otp = request.data.get("otp")

    user = User.objects.filter(username=username).first()

    if not user:
        return Response({"message": "User not found"})

    otp_record = OTP.objects.filter(user=user).order_by('-created_at').first()

    if otp_record and otp_record.code == otp:
        otp_record.delete()
        return Response({"message": "Login successful after OTP"})
    else:
        return Response({"message": "Invalid OTP"})