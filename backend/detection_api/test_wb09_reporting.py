from datetime import timedelta
import csv
import io

from django.test import TestCase
from django.utils import timezone

from detection_api.models import DetectionRun, DetectionResult
from detection_api.global_reporting import (
    build_report_data,
    apply_date_filter,
    safe_csv_value,
    create_csv_report,
    create_pdf_report,
)


class ReportingWhiteBoxTests(TestCase):

    def setUp(self):
        self.run1 = DetectionRun.objects.create(
            filename="report_test_1.csv",
            status="COMPLETED",
            total_records=100,
            attack_records=40,
            benign_records=60,
            specialist_records=5,
            corrected_predictions=2,
        )

        self.run2 = DetectionRun.objects.create(
            filename="report_test_2.csv",
            status="FAILED",
            total_records=50,
            attack_records=20,
            benign_records=30,
            specialist_records=3,
            corrected_predictions=1,
        )

        DetectionResult.objects.create(
            detection_run=self.run1,
            record_id="R001",
            parent_prediction="BENIGN",
            final_prediction="DDoS",
            parent_confidence=0.80,
            final_confidence=0.90,
            risk_score=80,
            risk_level="CRITICAL",
            attack_severity=85,
            detection_status="ATTACK",
        )

        DetectionResult.objects.create(
            detection_run=self.run1,
            record_id="R002",
            parent_prediction="BENIGN",
            final_prediction="BENIGN",
            parent_confidence=0.95,
            final_confidence=0.95,
            risk_score=10,
            risk_level="LOW",
            attack_severity=0,
            detection_status="BENIGN",
        )

        DetectionResult.objects.create(
            detection_run=self.run2,
            record_id="R003",
            parent_prediction="BENIGN",
            final_prediction="DDoS",
            parent_confidence=0.70,
            final_confidence=0.75,
            risk_score=60,
            risk_level="HIGH",
            attack_severity=85,
            detection_status="ATTACK",
        )

    def test_01_detection_run_aggregation(self):
        data = build_report_data()

        detection = data["detection"]

        self.assertEqual(detection["total_runs"], 2)
        self.assertEqual(detection["completed_runs"], 1)
        self.assertEqual(detection["failed_runs"], 1)
        self.assertEqual(detection["processing_runs"], 0)
        self.assertEqual(detection["total_records"], 150)
        self.assertEqual(detection["attack_records"], 60)
        self.assertEqual(detection["benign_records"], 90)

    def test_02_distribution_and_average_calculations(self):
        data = build_report_data()

        detection = data["detection"]

        self.assertEqual(data["attack_distribution"]["DDoS"], 2)
        self.assertEqual(data["attack_distribution"]["BENIGN"], 1)

        self.assertEqual(data["risk_distribution"]["CRITICAL"], 1)
        self.assertEqual(data["risk_distribution"]["LOW"], 1)
        self.assertEqual(data["risk_distribution"]["HIGH"], 1)

        self.assertAlmostEqual(
            detection["average_risk_score"], 50.0, places=2
        )

        self.assertAlmostEqual(
            detection["average_confidence"], 0.8667, places=3
        )

        self.assertEqual(detection["attack_percentage"], 40.0)
        self.assertEqual(detection["benign_percentage"], 60.0)

    def test_03_date_filtering(self):
        old_date = timezone.now() - timedelta(days=10)

        DetectionRun.objects.filter(pk=self.run1.pk).update(
            uploaded_at=old_date
        )

        start_date = timezone.localdate()
        end_date = timezone.localdate()

        data = build_report_data(start_date, end_date)

        self.assertEqual(data["detection"]["total_runs"], 1)
        self.assertEqual(data["detection"]["total_records"], 50)
        self.assertEqual(
            data["filters"]["start_date"], start_date.isoformat()
        )
        self.assertEqual(
            data["filters"]["end_date"], end_date.isoformat()
        )

    def test_04_csv_formula_injection_protection(self):
        self.assertEqual(safe_csv_value("Normal text"), "Normal text")
        self.assertEqual(safe_csv_value(None), "")

        dangerous_values = [
            "=SUM(A1:A2)",
            "+123",
            "-123",
            "@formula",
            "\tmalicious",
            "\rmalicious",
        ]

        for value in dangerous_values:
            with self.subTest(value=value):
                self.assertTrue(
                    safe_csv_value(value).startswith("'")
                )

    def test_05_csv_export_structure(self):
        response = create_csv_report()

        self.assertEqual(response.status_code, 200)
        self.assertIn("text/csv", response["Content-Type"])
        self.assertIn(
            "tracex_detection_report.csv",
            response["Content-Disposition"],
        )

        content = response.content.decode("utf-8")
        rows = list(csv.reader(io.StringIO(content)))

        self.assertEqual(rows[0][0], "Run ID")
        self.assertIn("Final Prediction", rows[0])
        self.assertIn("Risk Score", rows[0])
        self.assertEqual(len(rows), 4)

    def test_06_pdf_report_generation(self):
        response = create_pdf_report()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/pdf")
        self.assertIn(
            "tracex_security_report.pdf",
            response["Content-Disposition"],
        )
        self.assertTrue(response.content.startswith(b"%PDF"))


