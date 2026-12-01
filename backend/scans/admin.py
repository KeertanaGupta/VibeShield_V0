from django.contrib import admin

from scans.models import CodeChunk, Scan

admin.site.register(CodeChunk)
admin.site.register(Scan)
