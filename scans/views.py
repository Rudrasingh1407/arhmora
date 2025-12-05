import subprocess
import os
import json
from rest_framework.decorators import api_view
from rest_framework.response import Response
from rest_framework import status
from .models import Scan
from .serializers import ScanSerializer


@api_view(['POST'])
def start_scan(request):
    url = request.data.get("url")

    if not url:
        return Response({"error": "URL is required"}, status=400)

    scan = Scan.objects.create(url=url, status="running")

    report_dir = "wapiti_reports"
    os.makedirs(report_dir, exist_ok=True)

    output_file = f"{report_dir}/scan_{scan.id}.json"
    scan.report_path = output_file
    scan.save()

    try:
        # run wapiti in background
        subprocess.Popen([
            "wapiti",
            "-u", url,
            "-f", "json",
            "-o", output_file
        ])

        scan.status = "completed"
        scan.save()

    except Exception as e:
        scan.status = "failed"
        scan.save()
        return Response({"error": str(e)}, status=500)

    return Response({"message": "Scan started", "scan_id": scan.id})


@api_view(['GET'])
def list_scans(request):
    scans = Scan.objects.all().order_by('-id')
    serializer = ScanSerializer(scans, many=True)
    return Response(serializer.data)



@api_view(['GET'])
def get_report(request, scan_id):
    try:
        scan = Scan.objects.get(id=scan_id)
    except Scan.DoesNotExist:
        return Response({"error": "Scan not found"}, status=404)

    if not scan.report_path or not os.path.exists(scan.report_path):
        return Response({"error": "Report file not found"}, status=404)

    with open(scan.report_path, "r") as file:
        data = json.load(file)

    severity_map = {
        "SQL Injection": "Critical",
        "Blind SQL Injection": "Critical",
        "Reflected Cross Site Scripting": "High",
        "Stored Cross Site Scripting": "High",
        "Cross Site Scripting": "High",
        "File Disclosure": "High",
        "File Inclusion": "High",
        "Command Injection": "Critical",
        "Cleartext Submission of Password": "Medium",
        "Weak Password": "Medium",
        "Open Redirect": "Medium",
        "Directory Listing": "Low",
        "Information Disclosure": "Low"
    }

    cleaned = []

    vulns = data.get("vulnerabilities", {})

    for vuln_type, items in vulns.items():
        for item in items:
            cleaned.append({
                "type": vuln_type,
                "url": item.get("url"),
                "parameter": item.get("parameter"),
                "payload": item.get("payload"),
                "severity": severity_map.get(vuln_type, "Medium")
            })

    return Response(cleaned)
