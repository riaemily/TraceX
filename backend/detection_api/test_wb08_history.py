from django.contrib.auth.models import User
from django.urls import reverse
from rest_framework.test import APITestCase

from detection_api.models import DetectionRun, UserProfile


class DetectionHistoryWhiteBoxTests(APITestCase):

    def setUp(self):
        self.user = User.objects.create_user(
            username="wb08_researcher",
            password="TraceX_Test_Only_123!"
        )

        UserProfile.objects.create(
            user=self.user,
            role="RESEARCHER"
        )

        self.client.force_authenticate(user=self.user)
        self.url = "/api/history/"

    def create_run(self, filename):
        return DetectionRun.objects.create(
            filename=filename,
            status="COMPLETED",
            total_records=100,
            attack_records=30,
            benign_records=70,
            specialist_records=5,
            corrected_predictions=2,
            attack_percentage=30.0,
            benign_percentage=70.0,
            class_distribution={"BENIGN": 70, "DDoS": 30}
        )

    def test_01_retrieve_detection_history(self):
        self.create_run("first.csv")

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["total_runs"], 1)
        self.assertEqual(len(response.data["history"]), 1)
        self.assertEqual(
            response.data["history"][0]["filename"],
            "first.csv"
        )

    def test_02_pagination_limit_and_offset(self):
        for index in range(5):
            self.create_run(f"run_{index}.csv")

        response = self.client.get(
            self.url,
            {"limit": 2, "offset": 1}
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["total_runs"], 5)
        self.assertEqual(response.data["limit"], 2)
        self.assertEqual(response.data["offset"], 1)
        self.assertEqual(len(response.data["history"]), 2)

    def test_03_limit_greater_than_100(self):
        response = self.client.get(
            self.url,
            {"limit": 101}
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("error", response.data)

    def test_04_negative_offset(self):
        response = self.client.get(
            self.url,
            {"offset": -1}
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("error", response.data)

    def test_05_invalid_pagination_values(self):
        response = self.client.get(
            self.url,
            {"limit": "invalid", "offset": 0}
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.data["error"],
            "Invalid pagination parameters."
        )

    def test_06_empty_detection_history(self):
        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["total_runs"], 0)
        self.assertEqual(response.data["history"], [])

    def test_07_unauthenticated_request(self):
        self.client.force_authenticate(user=None)

        response = self.client.get(self.url)

        self.assertIn(response.status_code, [401, 403])


