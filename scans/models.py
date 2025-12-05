from django.db import models

class Scan(models.Model):
    url = models.CharField(max_length=255)
    status = models.CharField(max_length=20, default="pending")  # pending, running, completed, failed
    report_path = models.CharField(max_length=255, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.url} - {self.status}"
