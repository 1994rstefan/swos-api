import pytest
from swos_core import SwOSDevice


@pytest.mark.integration
def test_rb260gs_port_state(device: SwOSDevice) -> None:
    ports = device.get_ports()

    assert [port.number for port in ports] == [1, 2, 3, 4, 5, 6]
    assert all(isinstance(port.name, str) for port in ports)
    for port in ports:
        assert port.configured_speed_bps in {10_000_000, 100_000_000}
        assert port.poe_mode is None
        if port.link_up:
            assert port.speed_bps in {10_000_000, 100_000_000, 1_000_000_000}
            assert port.full_duplex is not None
        else:
            assert port.speed_bps is None
            assert port.full_duplex is None
