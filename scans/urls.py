from django.urls import path
from .views import start_scan, list_scans, get_report

urlpatterns = [
    path('start-scan/', start_scan),
    path('scans/', list_scans),
    path('scan/<int:scan_id>/', get_report),
]
