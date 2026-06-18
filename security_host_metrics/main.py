import logging

from security_host_metrics.airwatch_metrics import AirWatchMetrics
from security_host_metrics.airwatch_module import get_airwatch_devices
from security_host_metrics.crowdstrike_metrics import CrowdstrikeMetrics
from security_host_metrics.crowdstrike_module import get_crowdstrike_devices
from security_host_metrics.kandji_metrics import KandjiMetrics
from security_host_metrics.kandji_module import get_kandji_devices
from security_host_metrics.umbrella_metrics import UmbrellaMetrics
from security_host_metrics.umbrella_module import get_umbrella_devices

logger = logging.getLogger("security-metrics-main")


def main():
    """Main function to process all security tools"""
    try:
        crowdstrike = CrowdstrikeMetrics()
        umbrella = UmbrellaMetrics()
        kandji = KandjiMetrics()
        airwatch = AirWatchMetrics()

        logger.info("Fetching Crowdstrike devices...")
        crowdstrike_devices = get_crowdstrike_devices()
        if crowdstrike_devices:
            logger.info(f"Processing {len(crowdstrike_devices)} Crowdstrike devices")
            for device in crowdstrike_devices:
                crowdstrike.process_device(device)

        logger.info("Fetching Umbrella devices...")
        umbrella_devices = get_umbrella_devices()
        if umbrella_devices:
            logger.info(f"Processing {len(umbrella_devices)} Umbrella devices")
            for device in umbrella_devices:
                umbrella.process_device(device)

        logger.info("Fetching Kandji devices...")
        kandji_devices = get_kandji_devices()
        if kandji_devices:
            logger.info(f"Processing {len(kandji_devices)} Kandji devices")
            for device in kandji_devices:
                kandji.process_device(device)

        logger.info("Fetching AirWatch devices...")
        airwatch_devices = get_airwatch_devices()
        if airwatch_devices:
            logger.info(f"Processing {len(airwatch_devices)} AirWatch devices")
            for device in airwatch_devices:
                airwatch.process_device(device)

        logger.info("Successfully processed all device metrics")

    except Exception as e:
        logger.error(f"Error in main process: {e!s}")


if __name__ == "__main__":
    main()
