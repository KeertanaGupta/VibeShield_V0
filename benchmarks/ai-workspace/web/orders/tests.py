"""Functional tests (Django's test runner) — they must keep passing after a correct fix."""

from django.test import TestCase


class OrderTests(TestCase):
    def login(self, username):
        response = self.client.post(
            "/accounts/login/", {"username": username, "password": f"{username}-test-pass"}
        )
        self.assertEqual(response.status_code, 302)

    def test_orders_need_login(self):
        self.assertEqual(self.client.get("/api/orders/").status_code, 401)

    def test_user_lists_own_orders(self):
        self.login("alice")
        orders = self.client.get("/api/orders/").json()["orders"]
        self.assertEqual([o["item"] for o in orders], ["Desk lamp"])

    def test_user_opens_own_order(self):
        self.login("bob")
        response = self.client.get("/api/orders/2/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["item"], "Laptop")

    def test_missing_order(self):
        self.login("bob")
        self.assertEqual(self.client.get("/api/orders/99/").status_code, 404)
