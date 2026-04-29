from django.contrib import admin
from .models import User, Device, LoginAttempt, BlockedIP, OTP

admin.site.register(User)
admin.site.register(Device)
admin.site.register(LoginAttempt)
admin.site.register(BlockedIP)
admin.site.register(OTP)