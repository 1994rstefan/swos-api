import pytest
from swos_core import SwOSDevice
from swos_core.models import HostEntryType


@pytest.mark.integration
def test_rb260gs_host_table(device: SwOSDevice) -> None:
    hosts = device.get_hosts()

    assert any(host.entry_type is HostEntryType.DYNAMIC for host in hosts)
    for host in hosts:
        assert host.port_numbers == tuple(sorted(set(host.port_numbers)))
        if host.entry_type is HostEntryType.DYNAMIC:
            assert len(host.port_numbers) == 1
            assert not host.drop
            assert not host.mirror
