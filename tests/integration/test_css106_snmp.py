import pytest
from swos_core import SwOSDevice


@pytest.mark.integration
def test_rb260gs_snmp_configuration(device: SwOSDevice) -> None:
    info = device.get_snmp()

    assert len(info.community) <= 64
    assert len(info.contact) <= 64
    assert len(info.location) <= 64
