from django.core.management.base import BaseCommand

from tools.sync import sync_tools_and_agents


class Command(BaseCommand):
    help = "Sync the tool registry and agent whitelist into the database."

    def handle(self, *args, **options):
        counts = sync_tools_and_agents()
        self.stdout.write(
            self.style.SUCCESS(f"Synced {counts['tools']} tools, {counts['agents']} agents.")
        )
