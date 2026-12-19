"""Fixed RB260GS bench wiring, independent of production port capabilities."""

import os

from swos_core import SwOSDevice

MANAGEMENT_PORT = 1  # First standard RJ45 port, never the SFP cage.


def require_isolated_management(device: SwOSDevice) -> None:
    """Fail closed on miswiring, including when rechecking before RSTP cleanup."""

    if os.environ.get("SWOS_INTEGRATION_MANAGEMENT_PORT") != str(MANAGEMENT_PORT):
        raise AssertionError("Confirm bench wiring with SWOS_INTEGRATION_MANAGEMENT_PORT=1")
    management = device.get_system_info().management
    if management is None or MANAGEMENT_PORT not in management.allowed_port_numbers:
        raise AssertionError("Management must be allowed on ether1")
    ports = device.get_ports()
    if tuple(port.number for port in ports) != (1, 2, 3, 4, 5, 6):
        raise AssertionError("Expected the complete six-port RB260GS topology")
    if tuple(port.number for port in ports if port.link_up) != (MANAGEMENT_PORT,):
        raise AssertionError("Only ether1 may be linked; disconnect ether2-5 and SFP")
