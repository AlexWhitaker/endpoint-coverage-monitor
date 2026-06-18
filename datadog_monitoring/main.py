import os
import sys

from datadog_monitoring.datadog_monitor import DatadogAPIError, RestrictionMonitor, StateFileError
from datadog_monitoring.jira_service import JiraTicketCreator


def main():
    dd_api_key = os.environ.get("DD_API_KEY")
    dd_app_key = os.environ.get("DD_APP_KEY")

    if not all([dd_api_key, dd_app_key]):
        print("Error: DD_API_KEY and DD_APP_KEY environment variables are required")
        sys.exit(1)

    critical_sources = os.environ.get("CRITICAL_LOG_SOURCES", "crowdstrike,cisco-duo").split(",")
    security_role = os.environ.get("SECURITY_ROLE_NAME", "Security")

    try:
        monitor = RestrictionMonitor(
            dd_api_key,
            dd_app_key,
            critical_sources=critical_sources,
            security_role=security_role,
        )
        jira_creator = JiraTicketCreator()

        current_state = monitor.get_restriction_state()
        previous_state = monitor.load_previous_state()
        changes = monitor.analyze_changes(previous_state, current_state)

        if changes:
            print(f"Detected {len(changes)} change(s) in log restrictions")
            for change in changes:
                print(f"  [{change.severity}] {change.type}")
                try:
                    ticket_url = jira_creator.create_ticket(change)
                    print(f"  Created ticket: {ticket_url}")
                except Exception as e:
                    print(f"  Failed to create ticket: {e!s}")

            monitor.send_to_datadog(changes)
        else:
            print("No changes detected in security-critical log restrictions.")

        monitor.save_current_state(current_state)

    except (DatadogAPIError, StateFileError) as e:
        print(f"Error: {e!s}")
        sys.exit(1)
    except Exception as e:
        print(f"Unexpected error: {e!s}")
        sys.exit(1)


if __name__ == "__main__":
    main()
