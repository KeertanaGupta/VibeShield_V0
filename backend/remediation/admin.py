from django.contrib import admin

from remediation.models import Approval, Patch, TestRun

admin.site.register(Approval)
admin.site.register(Patch)
admin.site.register(TestRun)
