from rest_framework.decorators import api_view
from rest_framework.response import Response
from django.contrib.auth import authenticate, get_user_model
from django.utils import timezone
from datetime import timedelta
import random

from .models import LoginAttempt, Device, OTP, BlockedIP
from .serializers import UserSerializer

User = get_user_model()

# -----------------------
# Helper Functions
# -----------------------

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


# -----------------------
# Signup
# -----------------------

@api_view(['POST'])
def signup(request):
    serializer = UserSerializer(data=request.data)

    if serializer.is_valid():
        serializer.save()
        return Response({"message": "User created successfully"})

    return Response(serializer.errors)


# -----------------------
# Login
# -----------------------

@api_view(['POST'])
def login(request):
    username = request.data.get("username")
    password = request.data.get("password")

    ip = get_client_ip(request)
    device_info = get_device_info(request)

    # Check blocked IP
    blocked = BlockedIP.objects.filter(
        ip_address=ip,
        blocked_until__gt=timezone.now()
    ).exists()

    if blocked:
        return Response({"message": "Your IP is temporarily blocked"})

    user = authenticate(username=username, password=password)

    if user:
        risk = 40   # 🔥 force OTP for testing

        # OTP required
        if risk >= 30:
            otp_code = generate_otp()
            OTP.objects.create(user=user, code=otp_code)

            print("OTP:", otp_code)

            return Response({
                "message": "OTP required",
                "otp": otp_code
            })

        return Response({"message": "Login successful"})

    else:
        return Response({"message": "Invalid credentials"})


# -----------------------
# Verify OTP
# -----------------------

@api_view(['POST'])
def verify_otp(request):
    print("RAW DATA:", request.data)

    username = request.data.get("username")
    otp = request.data.get("otp")

    print("USERNAME:", username)
    print("OTP:", otp)

    if not username:
        return Response({"message": "Username missing"})

    user = User.objects.filter(username=username).first()

    if not user:
        return Response({"message": "User not found"})

    otp_record = OTP.objects.filter(user=user).order_by('-created_at').first()

    if otp_record and otp_record.code == otp:
        otp_record.delete()
        return Response({"message": "Login successful after OTP"})
    else:
        return Response({"message": "Invalid OTP"})