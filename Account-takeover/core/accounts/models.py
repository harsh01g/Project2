from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    email = models.EmailField(unique=True)


class Device(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    device_name = models.CharField(max_length=255)
    browser = models.CharField(max_length=255)
    os = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)


class LoginAttempt(models.Model):
    STATUS_CHOICES = [
        ('success', 'Success'),
        ('fail', 'Fail'),
        ('blocked', 'Blocked'),
    ]

    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True)
    ip_address = models.GenericIPAddressField()
    device = models.CharField(max_length=255)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES)
    risk_score = models.IntegerField()
    timestamp = models.DateTimeField(auto_now_add=True)


class BlockedIP(models.Model):
    ip_address = models.GenericIPAddressField()
    reason = models.CharField(max_length=255)
    blocked_until = models.DateTimeField()


class OTP(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    code = models.CharField(max_length=6)
    created_at = models.DateTimeField(auto_now_add=True)