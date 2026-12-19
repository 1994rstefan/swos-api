import pytest
from swos_core import SwOSDevice


@pytest.mark.integration
def test_rb260gs_rstp_state(device: SwOSDevice) -> None:
    info = device.get_rstp()

    assert [port.number for port in info.ports] == [1, 2, 3, 4, 5, 6]
    assert len(info.root_bridge_mac.split(":")) == 6
