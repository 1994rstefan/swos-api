import pytest
from swos_core import SwOSDevice


@pytest.mark.integration
def test_rb260gs_vlan_configuration(device: SwOSDevice) -> None:
    ports = device.get_port_vlans()
    vlans = device.get_vlans()

    assert [port.number for port in ports] == [1, 2, 3, 4, 5, 6]
    assert all(1 <= port.default_vlan_id <= 4095 for port in ports)
    assert len({vlan.vlan_id for vlan in vlans}) == len(vlans)
    for vlan in vlans:
        assert [port.port_number for port in vlan.ports] == [1, 2, 3, 4, 5, 6]
