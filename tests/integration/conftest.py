"""Probe the actual hardware for each test, using the default firmware policy."""

import os

import pytest
from swos_core import DeviceConnection, FirmwareSafetyPolicy, PluginRegistry, SwOSDevice

from .css106 import require_isolated_management


@pytest.fixture
def connection() -> DeviceConnection:
    return DeviceConnection(
        url=os.environ.get("SWOS_INTEGRATION_URL", "http://192.168.88.1"),
        username=os.environ.get("SWOS_INTEGRATION_USERNAME", "admin"),
        password=os.environ.get("SWOS_INTEGRATION_PASSWORD", ""),
    )


@pytest.fixture
def registry() -> PluginRegistry:
    return PluginRegistry.discover()


@pytest.fixture
def device(
    request: pytest.FixtureRequest, connection: DeviceConnection, registry: PluginRegistry
) -> SwOSDevice:
    identity = registry.probe(connection)
    assert identity.product_code == "CSS106-5G-1S"
    assert identity.marketing_name == "RB260GS"
    target = registry.connect(identity, connection, FirmwareSafetyPolicy())
    request.node.user_properties.extend(
        [
            ("product_code", identity.product_code),
            ("firmware_version", identity.firmware_version),
            ("build_id", identity.build_id),
        ]
    )
    if request.node.get_closest_marker("destructive") is not None:
        require_isolated_management(target)
    return target
