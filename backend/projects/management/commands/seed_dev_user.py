"""Create (or reset) the local dashboard login from DEV_USERNAME / DEV_USER_PASSWORD in .env."""

import os

from django.core.management.base import BaseCommand, CommandError

from projects.models import User


class Command(BaseCommand):
    help = "Create the local development user from .env (never used outside local dev)."

    def add_arguments(self, parser):
        parser.add_argument("--github-username", default="")

    def handle(self, *args, github_username: str, **options):
        username = os.environ.get("DEV_USERNAME", "")
        password = os.environ.get("DEV_USER_PASSWORD", "")
        if not username or len(password) < 12:
            raise CommandError("Set DEV_USERNAME and a DEV_USER_PASSWORD (12+ chars) in .env.")
        user, created = User.objects.get_or_create(username=username)
        user.set_password(password)
        if github_username:
            user.github_username = github_username
        user.save()
        self.stdout.write(self.style.SUCCESS(f"{'Created' if created else 'Updated'} {username}."))
