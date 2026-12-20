from pathlib import Path

import pytest
from pydantic import SecretStr
from swos_core.errors import (
    AuthenticationError,
    HttpStatusError,
    InvalidOperationError,
    ManagementStateUncertainError,
    PasswordUpdateRejectedError,
    ProtocolError,
    TransportError,
    UnsupportedFirmwareError,
)
from swos_core.models import (
    AddressMode,
    DeviceConnection,
    DeviceNameUpdate,
    ForcedPortNegotiation,
    ForwardingMatrixUpdate,
    ForwardingMirroringUpdate,
    ForwardingPortPolicyUpdate,
    HostEntry,
    PasswordUpdate,
    PortConfigurationUpdate,
    PortNameUpdate,
    PortVlanPolicyUpdate,
    RstpBridgeUpdate,
    RstpPortEnableUpdate,
    SnmpConfigurationUpdate,
    SnmpMetadataUpdate,
    SystemConfigurationUpdate,
    VlanInfo,
    VlanMembershipMode,
    VlanPortMembership,
)
from swos_core.plugins import PluginRegistry
from swos_core.safety import FirmwareSafetyPolicy
from swos_device_css106 import CSS106Plugin, plugin
from swos_device_css106.adapter import (
    MANAGEMENT_READBACK_ATTEMPTS,
    _replace_url_host,
    _validate_readback_url,
)
from swos_device_css106.protocol import (
    MAX_ACL_RULES,
    MAX_ADMIN_PASSWORD_UNITS,
    MAX_DEVICE_NAME_UNITS,
    MAX_NESTING_DEPTH,
    MAX_PAYLOAD_BYTES,
    MAX_PORT_NAME_UNITS,
    MAX_SNMP_TEXT_UNITS,
    MAX_STATIC_HOSTS,
    MAX_VLAN_ENTRIES,
    UPTIME_TICKS_PER_SECOND,
    acl_rules_from_payload,
    dynamic_hosts_from_payload,
    encode_acl_rules,
    encode_forwarding_matrix_update,
    encode_forwarding_mirroring_update,
    encode_forwarding_port_policy_update,
    encode_password_update,
    encode_port_configuration_update,
    encode_port_name_update,
    encode_port_vlan_policy_update,
    encode_rstp_bridge_update,
    encode_rstp_port_enable_update,
    encode_snmp_configuration_update,
    encode_snmp_metadata_update,
    encode_static_hosts,
    encode_system_configuration_update,
    encode_vlans,
    forwarding_from_payload,
    identity_from_system,
    igmp_groups_from_payload,
    parse_payload,
    parse_table_payload,
    port_statistics_from_payload,
    port_vlan_write_state_from_payload,
    port_vlans_from_forwarding_payload,
    ports_from_link_payload,
    rstp_from_payloads,
    sfp_from_payload,
    snmp_from_payload,
    static_hosts_from_payload,
    system_configuration_write_state_from_payload,
    system_info_from_payload,
    validate_device_name,
    validate_password_update,
    vlan_table_write_state_from_payload,
    vlans_from_payload,
)

FIXTURE = Path(__file__).parent / "fixtures" / "sys.b"
SYSTEM_220_FIXTURE = FIXTURE.with_name("sys-2.20.b")
SYSTEM_WRITE_FIXTURE = Path(__file__).parent / "fixtures" / "sys_write.b"
LINK_FIXTURE = Path(__file__).parent / "fixtures" / "link.b"
STATS_FIXTURE = Path(__file__).parent / "fixtures" / "stats.b"
FORWARDING_FIXTURE = Path(__file__).parent / "fixtures" / "fwd.b"
VLAN_FIXTURE = Path(__file__).parent / "fixtures" / "vlan.b"
STATIC_HOST_FIXTURE = Path(__file__).parent / "fixtures" / "host.b"
DYNAMIC_HOST_FIXTURE = Path(__file__).parent / "fixtures" / "dhost.b"
RSTP_FIXTURE = Path(__file__).parent / "fixtures" / "rstp.b"
RSTP_SYSTEM_FIXTURE = Path(__file__).parent / "fixtures" / "rstp_sys.b"
SNMP_FIXTURE = Path(__file__).parent / "fixtures" / "snmp.b"
SFP_FIXTURE = Path(__file__).parent / "fixtures" / "sfp.b"
IGMP_FIXTURE = Path(__file__).parent / "fixtures" / "igmp.b"
ACL_FIXTURE = Path(__file__).parent / "fixtures" / "acl.b"


class FakeTransport:
    def __init__(self, response: bytes | tuple[bytes, ...]) -> None:
        self.responses = iter(response) if isinstance(response, tuple) else None
        self.response = response if isinstance(response, bytes) else None
        self.requests: list[tuple[str, str]] = []
        self.request_details: list[tuple[str, str, bytes | str | None, dict[str, str] | None]] = []
        self.closed = False

    def request(
        self,
        method: str,
        path: str,
        *,
        content: bytes | str | None = None,
        headers: dict[str, str] | None = None,
        max_response_bytes: int | None = None,
    ) -> bytes:
        self.requests.append((method, path))
        self.request_details.append((method, path, content, headers))
        assert max_response_bytes == MAX_PAYLOAD_BYTES
        if self.responses is not None:
            return next(self.responses)
        assert self.response is not None
        return self.response

    def __enter__(self) -> "FakeTransport":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        self.closed = True


class FailingTransport(FakeTransport):
    def __init__(self, error: Exception) -> None:
        super().__init__(b"")
        self.error = error

    def request(
        self,
        method: str,
        path: str,
        *,
        content: bytes | str | None = None,
        headers: dict[str, str] | None = None,
        max_response_bytes: int | None = None,
    ) -> bytes:
        self.requests.append((method, path))
        self.request_details.append((method, path, content, headers))
        assert max_response_bytes == MAX_PAYLOAD_BYTES
        raise self.error


class PostFailingTransport(FakeTransport):
    def __init__(self, response: bytes, error: Exception) -> None:
        super().__init__(response)
        self.error = error

    def request(
        self,
        method: str,
        path: str,
        *,
        content: bytes | str | None = None,
        headers: dict[str, str] | None = None,
        max_response_bytes: int | None = None,
    ) -> bytes:
        if method == "POST":
            self.requests.append((method, path))
            self.request_details.append((method, path, content, headers))
            assert max_response_bytes == MAX_PAYLOAD_BYTES
            raise self.error
        return super().request(
            method,
            path,
            content=content,
            headers=headers,
            max_response_bytes=max_response_bytes,
        )


def fixture_payload() -> bytes:
    return FIXTURE.read_bytes()


def link_fixture_payload() -> bytes:
    return LINK_FIXTURE.read_bytes()


def renamed_link_payload(name: str) -> bytes:
    encoded = name.encode("ascii").hex().encode("ascii")
    return link_fixture_payload().replace(b"506f727431", encoded, 1)


def renamed_system_payload(name: str, fixture: Path = FIXTURE) -> bytes:
    encoded = name.encode("ascii").hex().encode("ascii")
    return (
        fixture.read_bytes()
        .replace(b"4f666669636520537769746368", encoded, 1)
        .replace(b"igmq:0x01", b"igmq:0x00")
    )


def configured_system_payload() -> bytes:
    payload = fixture_payload()
    replacements = (
        (b"sip:0x0158a8c0", b"sip:0x0a0200c0"),
        (b"amac:'000000000000'", b"amac:'020000000005'"),
        (b"id:'4f666669636520537769746368'", b"id:'436f726520537769746368'"),
        (b"alla:0x00000000", b"alla:0x006433c6"),
        (b"allm:0x00", b"allm:0x18"),
        (b"allp:0x3f", b"allp:0x23"),
        (b"ivl:0x00", b"ivl:0x01"),
        (b"igmp:0x00", b"igmp:0x01"),
        (b"igmq:0x01", b"igmq:0x00"),
        (b"igfl:0x00", b"igfl:0x02"),
        (b"igve:0x00", b"igve:0x01"),
        (b"pdsc:0x3f", b"pdsc:0x21"),
    )
    for old, new in replacements:
        payload = payload.replace(old, new)
    return payload


def system_payload_with(*replacements: tuple[bytes, bytes]) -> bytes:
    payload = fixture_payload()
    for old, new in replacements:
        payload = payload.replace(old, new)
    return payload


def system_configuration_update() -> SystemConfigurationUpdate:
    return SystemConfigurationUpdate(
        static_ip="192.0.2.10",
        admin_mac_address="02:00:00:00:00:05",
        name="Core Switch",
        allow_from="198.51.100.0",
        allow_prefix_length=24,
        allowed_port_numbers=(1, 2, 6),
        independent_vlan_lookup=True,
        igmp_enabled=True,
        igmp_querier=False,
        igmp_fast_leave_port_numbers=(2,),
        igmp_version="v3",
        discovery_protocol_port_numbers=(1, 6),
    )


def updated_snmp_payload(*, contact: str = "Ops", location: str = "Office") -> bytes:
    return (
        b"{en:0x01,com:'7075626c6963',ci:'"
        + contact.encode("ascii").hex().encode("ascii")
        + b"',loc:'"
        + location.encode("ascii").hex().encode("ascii")
        + b"'}"
    )


def stats_fixture_payload() -> bytes:
    return STATS_FIXTURE.read_bytes()


def forwarding_fixture_payload() -> bytes:
    return FORWARDING_FIXTURE.read_bytes()


def updated_forwarding_payload(
    *,
    lock: bytes = b"00",
    lock_on_first: bytes = b"00",
    rates: bytes | None = None,
) -> bytes:
    payload = forwarding_fixture_payload()
    payload = payload.replace(b"lck:0x00", b"lck:0x" + lock)
    payload = payload.replace(b"lckf:0x00", b"lckf:0x" + lock_on_first)
    if rates is not None:
        payload = payload.replace(
            b"or:[0x00000000,0x00000000,0x00000000,0x00000000,0x00000000,0x00000000]",
            rates,
        )
    return payload


def vlan_fixture_payload() -> bytes:
    return VLAN_FIXTURE.read_bytes()


def static_host_fixture_payload() -> bytes:
    return STATIC_HOST_FIXTURE.read_bytes()


def dynamic_host_fixture_payload() -> bytes:
    return DYNAMIC_HOST_FIXTURE.read_bytes()


def rstp_fixture_payload() -> bytes:
    return RSTP_FIXTURE.read_bytes()


def rstp_system_fixture_payload() -> bytes:
    return RSTP_SYSTEM_FIXTURE.read_bytes()


def snmp_fixture_payload() -> bytes:
    return SNMP_FIXTURE.read_bytes()


def sfp_fixture_payload() -> bytes:
    return SFP_FIXTURE.read_bytes()


def igmp_fixture_payload() -> bytes:
    return IGMP_FIXTURE.read_bytes()


def acl_fixture_payload() -> bytes:
    return ACL_FIXTURE.read_bytes()


def test_plugin_declares_exact_hardware_validated_support() -> None:
    assert plugin.family == "css106"
    assert plugin.distribution_name == "swos-device-css106"
    assert {
        (record.product_code, record.firmware_version, record.build_id)
        for record in plugin.support_records()
    } == {
        ("CSS106-5G-1S", "2.19", "0x6a181cd5"),
        ("CSS106-5G-1S", "2.20", "0x6b11519b"),
    }


@pytest.mark.parametrize(
    ("version", "build"),
    [
        ("2.20", None),
        ("2.20", "0x6b11519c"),
        ("2.20", "0x6a181cd5"),
        ("2.19", "0x6b11519b"),
        ("2.20.0", "0x6b11519b"),
        ("2.21", "0x6b11519b"),
    ],
)
def test_default_policy_rejects_unqualified_version_build_pairs(
    version: str, build: str | None
) -> None:
    identity = identity_from_system(parse_payload(SYSTEM_220_FIXTURE.read_bytes()))
    assert identity is not None
    untested = identity.model_copy(update={"firmware_version": version, "build_id": build})
    registry = PluginRegistry([plugin])
    for write in (False, True):
        with pytest.raises(UnsupportedFirmwareError):
            registry.resolve(untested, FirmwareSafetyPolicy(), write=write)


def test_installed_entry_point_is_discoverable() -> None:
    assert "css106" in PluginRegistry.discover().known_families


@pytest.mark.parametrize(
    ("fixture", "version", "build"),
    [(FIXTURE, "2.19", "0x6a181cd5"), (SYSTEM_220_FIXTURE, "2.20", "0x6b11519b")],
)
def test_probe_and_adapter_normalize_system_data(fixture: Path, version: str, build: str) -> None:
    transport = FakeTransport(fixture.read_bytes())
    tested_plugin = CSS106Plugin(transport_factory=lambda connection: transport)  # type: ignore[arg-type]
    connection = DeviceConnection(url="http://192.0.2.1")

    registry = PluginRegistry([tested_plugin])
    identity = registry.probe(connection)
    adapter = registry.connect(identity, connection, FirmwareSafetyPolicy())
    info = adapter.get_system_info()

    assert identity.product_code == "CSS106-5G-1S"
    assert identity.marketing_name == "RB260GS"
    assert identity.firmware_version == version
    assert identity.build_id == build
    assert info.name == "Office Switch"
    assert info.uptime_seconds == 0x0012B0F5 // UPTIME_TICKS_PER_SECOND
    assert info.current_ip == "192.168.88.1"
    assert info.static_ip == "192.168.88.1"
    assert info.mac_address == "02:00:00:00:00:01"
    assert info.serial_number == "TEST1234"
    assert info.management is not None
    assert info.management.address_mode.value == "dhcp_with_fallback"
    assert info.management.allowed_port_numbers == (1, 2, 3, 4, 5, 6)
    assert info.management.allowed_vlan_id is None
    assert info.igmp is not None
    assert info.igmp.querier_configured
    assert not info.igmp.querier_effective
    assert info.discovery_protocol_port_numbers == (1, 2, 3, 4, 5, 6)
    assert info.health is not None
    assert info.health.temperature_celsius is None
    assert adapter.capabilities.supports("admin_password_write")
    assert adapter.capabilities.supports("rstp_port_enable_write")
    assert adapter.capabilities.supports("forwarding_port_policy_write")
    assert adapter.capabilities.supports("rstp_bridge_write")
    assert adapter.capabilities.supports("forwarding_matrix_write")
    assert adapter.capabilities.supports("forwarding_mirroring_write")
    assert adapter.capabilities.supports("snmp_configuration_write")
    assert adapter.capabilities.supports("static_hosts_write")
    assert adapter.capabilities.supports("system_configuration_write")
    assert adapter.capabilities.supports("acl_write")
    assert adapter.capabilities.supports("vlan_table_write")
    assert transport.requests == [("GET", "/sys.b"), ("GET", "/sys.b")]


def test_adapter_normalizes_port_state() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(link_fixture_payload())
    tested_plugin = CSS106Plugin(transport_factory=lambda connection: transport)  # type: ignore[arg-type]
    adapter = tested_plugin.create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=tested_plugin.support_records()[0],
    )

    ports = adapter.get_ports()

    assert len(ports) == 6
    assert ports[0].name == "Port1"
    assert ports[0].link_up
    assert ports[0].speed_bps == 1_000_000_000
    assert ports[0].full_duplex is True
    assert ports[0].configured_speed_bps == 100_000_000
    assert ports[0].configured_full_duplex
    assert ports[0].poe_mode is None
    assert ports[4].name == "Port5"
    assert not ports[4].link_up
    assert ports[4].speed_bps is None
    assert ports[4].full_duplex is None
    assert ports[5].name == "SFP"
    assert transport.requests == [("GET", "/link.b")]


def test_port_parser_rejects_inconsistent_link_fields() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None

    wrong_length = parse_payload(link_fixture_payload())
    wrong_length["nm"] = ["506f727431"]
    with pytest.raises(ProtocolError, match="must contain 6 values"):
        ports_from_link_payload(wrong_length, identity)

    oversized_mask = parse_payload(link_fixture_payload())
    oversized_mask["en"] = 0x7F
    with pytest.raises(ProtocolError, match="6-port bitmask"):
        ports_from_link_payload(oversized_mask, identity)

    unknown_speed = parse_payload(link_fixture_payload())
    unknown_speed["lnk"] = 0x3F
    with pytest.raises(ProtocolError, match="unknown link speed 3"):
        ports_from_link_payload(unknown_speed, identity)


def test_port_parser_handles_supported_link_variants_and_empty_names() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    data = parse_payload(link_fixture_payload())
    names = data["nm"]
    speeds = data["spd"]
    assert isinstance(names, list)
    assert isinstance(speeds, list)
    names[0] = ""
    speeds[0] = 0
    speeds[1] = 1
    data["en"] = 0x3E
    data["an"] = 0x3E
    data["fct"] = 0x3E
    data["dpx"] = 0x2D

    ports = ports_from_link_payload(data, identity)

    assert ports[0].name == ""
    assert not ports[0].enabled
    assert ports[0].speed_bps == 10_000_000
    assert not ports[0].auto_negotiation
    assert not ports[0].flow_control
    assert ports[1].speed_bps == 100_000_000
    assert ports[1].full_duplex is False


def test_port_name_encoder_emits_exact_complete_link_write() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None

    content, _ = encode_port_name_update(
        parse_payload(link_fixture_payload()),
        identity,
        PortNameUpdate(number=1, name="Uplink"),
    )

    assert content == (
        b"{en:0x3f,nm:['55706c696e6b','506f727432','506f727433','506f727434',"
        b"'506f727435','534650'],an:0x3f,spdc:[0x01,0x01,0x01,0x01,0x01,0x00],"
        b"dpxc:0x3f,fct:0x3f}"
    )


def test_port_configuration_encoder_emits_exact_complete_link_write() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None

    content, desired = encode_port_configuration_update(
        parse_payload(link_fixture_payload()),
        identity,
        PortConfigurationUpdate(
            number=5,
            enabled=False,
            negotiation=ForcedPortNegotiation(speed_bps=10_000_000, duplex="half"),
            flow_control=False,
        ),
    )

    assert content == (
        b"{en:0x2f,nm:['506f727431','506f727432','506f727433','506f727434',"
        b"'506f727435','534650'],an:0x2f,spdc:[0x01,0x01,0x01,0x01,0x00,0x00],"
        b"dpxc:0x2f,fct:0x2f}"
    )
    assert desired.raw_names[-1] == "534650"
    assert desired.configured_speeds[-1] == 0
    assert b"lnk" not in content
    assert b"spd:" not in content
    assert b"dpx:" not in content


def test_auto_negotiation_preserves_dormant_speed_and_duplex() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    data = parse_payload(link_fixture_payload())
    data["an"] = 0x2F
    data["dpxc"] = 0x2F
    speeds = data["spdc"]
    assert isinstance(speeds, list)
    speeds[4] = 0

    content, desired = encode_port_configuration_update(
        data,
        identity,
        PortConfigurationUpdate(number=5, negotiation="auto"),
    )

    assert desired.auto_negotiation_mask == 0x3F
    assert desired.configured_speeds[4] == 0
    assert desired.configured_duplex_mask == 0x2F
    assert b"an:0x3f" in content
    assert b"spdc:[0x01,0x01,0x01,0x01,0x00,0x00]" in content
    assert b"dpxc:0x2f" in content


def test_link_encoders_manage_port_6() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    data = parse_payload(link_fixture_payload())

    name_content, name_state = encode_port_name_update(
        data,
        identity,
        PortNameUpdate(number=6, name="Management"),
    )
    configuration_content, configuration_state = encode_port_configuration_update(
        data,
        identity,
        PortConfigurationUpdate(number=6, flow_control=False),
    )

    assert name_state.raw_names[5] == "4d616e6167656d656e74"
    assert parse_payload(name_content)["nm"][-1] == "4d616e6167656d656e74"
    assert configuration_state.flow_control_mask == 0x1F
    assert parse_payload(configuration_content)["fct"] == 0x1F


def test_system_configuration_encoder_emits_exact_full_ui_object() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None

    content, desired = encode_system_configuration_update(
        parse_payload(fixture_payload()),
        identity,
        system_configuration_update(),
    )

    assert content == SYSTEM_WRITE_FIXTURE.read_bytes().strip()
    assert tuple(parse_payload(content)) == (
        "iptp",
        "sip",
        "amac",
        "id",
        "alla",
        "allm",
        "allp",
        "avln",
        "ivl",
        "igmp",
        "igmq",
        "igfl",
        "igve",
        "pdsc",
    )
    assert desired.static_ip == 0x0A0200C0
    assert desired.allow_from == 0x006433C6
    assert desired.admin_mac == "020000000005"
    assert desired.igmp_version == 1
    assert desired.allowed_ports_mask & 0x20
    assert desired.discovery_protocol_mask & 0x20
    assert not desired.igmp_fast_leave_mask & 0x20


def test_system_configuration_encoder_maps_enums_and_wire_zero_values() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None

    content, desired = encode_system_configuration_update(
        parse_payload(fixture_payload()),
        identity,
        SystemConfigurationUpdate(
            address_mode=AddressMode.STATIC,
            static_ip="unset",
            admin_mac_address="unset",
            allow_from="unset",
            allowed_vlan_id="unset",
        ),
    )

    assert content.startswith(b"{iptp:0x01,sip:0x00,amac:'000000000000'")
    assert b"alla:0x00" in content
    assert b"avln:0x00" in content
    assert desired.address_mode == 1


def test_system_configuration_uses_ui_minimal_even_width_hex() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    content, _ = encode_system_configuration_update(
        parse_payload(fixture_payload()),
        identity,
        SystemConfigurationUpdate(
            allow_from="1.0.0.0",
            allow_prefix_length=1,
            allowed_vlan_id=256,
        ),
    )

    assert b"alla:0x01" in content
    assert b"allm:0x01" in content
    assert b"avln:0x0100" in content
    assert b"alla:0x00000001" not in content


def test_system_configuration_forces_querier_off_when_snooping_is_off() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    data = parse_payload(fixture_payload())

    state = system_configuration_write_state_from_payload(data, identity)
    assert state.igmp_enabled == 0
    assert state.igmp_querier == 0

    name_content, name_desired = encode_system_configuration_update(
        data,
        identity,
        SystemConfigurationUpdate(name="Core Switch"),
    )
    assert b"igmp:0x00,igmq:0x00" in name_content
    assert name_desired.igmp_querier == 0

    enabled_content, enabled_desired = encode_system_configuration_update(
        data,
        identity,
        SystemConfigurationUpdate(igmp_enabled=True),
    )
    assert b"igmp:0x01,igmq:0x00" in enabled_content
    assert enabled_desired.igmp_querier == 0

    querier_content, querier_desired = encode_system_configuration_update(
        data,
        identity,
        SystemConfigurationUpdate(igmp_enabled=True, igmp_querier=True),
    )
    assert b"igmp:0x01,igmq:0x01" in querier_content
    assert querier_desired.igmp_querier == 1

    disabled_content, disabled_desired = encode_system_configuration_update(
        data,
        identity,
        SystemConfigurationUpdate(igmp_enabled=False, igmp_querier=True),
    )
    assert b"igmp:0x00,igmq:0x00" in disabled_content
    assert disabled_desired.igmp_querier == 0


def test_system_configuration_encoder_writes_port_6_mask_changes() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    data = parse_payload(fixture_payload())

    content, desired = encode_system_configuration_update(
        data,
        identity,
        SystemConfigurationUpdate(
            allowed_port_numbers=(1, 2),
            igmp_fast_leave_port_numbers=(6,),
            discovery_protocol_port_numbers=(1,),
        ),
    )

    assert desired.allowed_ports_mask == 0x03
    assert desired.igmp_fast_leave_mask == 0x20
    assert desired.discovery_protocol_mask == 0x01
    assert parse_payload(content)["allp"] == 0x03


@pytest.mark.parametrize(
    "name, message",
    [
        ("x" * (MAX_DEVICE_NAME_UNITS + 1), "cannot exceed"),
        ("Core\nSwitch", "printable Unicode"),
        ("😀" * 9, "UTF-16 code units"),
        ("Core\N{RIGHT-TO-LEFT OVERRIDE}", "printable Unicode"),
    ],
)
def test_device_name_encoder_rejects_unvalidated_values(name: str, message: str) -> None:
    with pytest.raises(InvalidOperationError, match=message):
        validate_device_name(name)


def test_adapter_rejects_unsafe_device_name_before_transport() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(())
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match="printable Unicode"):
        adapter.set_device_name(DeviceNameUpdate(name="unsafe\nname"))

    assert transport.requests == []


@pytest.mark.parametrize(
    "name, message",
    [
        ("x" * (MAX_PORT_NAME_UNITS + 1), "cannot exceed"),
        ("Upl\nink", "printable Unicode"),
        ("😀" * 9, "UTF-16 code units"),
        ("Upl\ud800ink", "printable Unicode"),
    ],
)
def test_port_name_encoder_rejects_unvalidated_values(name: str, message: str) -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None

    with pytest.raises(InvalidOperationError, match=message):
        encode_port_name_update(
            parse_payload(link_fixture_payload()),
            identity,
            PortNameUpdate(number=1, name=name),
        )


def test_name_encoders_use_ui_cesu8_and_utf16_unit_limits() -> None:
    assert validate_device_name("Café") == b"Caf\xc3\xa9"
    assert validate_device_name("😀" * 8) == bytes.fromhex("eda0bdedb880") * 8

    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    data = parse_payload(link_fixture_payload())
    names = data["nm"]
    assert isinstance(names, list)
    names[0] = "eda0bdedb880"
    assert ports_from_link_payload(data, identity)[0].name == "😀"


def test_ui_text_decoder_truncates_at_nul_before_decoding_following_cesu8() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    data = parse_payload(link_fixture_payload())
    names = data["nm"]
    assert isinstance(names, list)
    names[0] = "55706c696e6b00eda0bd"

    assert ports_from_link_payload(data, identity)[0].name == "Uplink"


@pytest.mark.parametrize("raw_name", ["eda0bd", "edb880"])
def test_ui_text_decoder_rejects_unpaired_cesu8_surrogates(raw_name: str) -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    data = parse_payload(link_fixture_payload())
    names = data["nm"]
    assert isinstance(names, list)
    names[0] = raw_name

    with pytest.raises(ProtocolError, match="unpaired surrogate"):
        ports_from_link_payload(data, identity)


def test_adapter_sets_and_verifies_port_name() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    changed_link = link_fixture_payload().replace(b"534650", b"4d616e6167656d656e74")
    transport = FakeTransport((fixture_payload(), link_fixture_payload(), b"", changed_link))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_port_name(PortNameUpdate(number=6, name="Management"))

    assert result.changed
    assert result.value.name == "Management"
    assert transport.requests == [
        ("GET", "/sys.b"),
        ("GET", "/link.b"),
        ("POST", "/link.b"),
        ("GET", "/link.b"),
    ]
    post = transport.request_details[2]
    assert post[2] == (
        b"{en:0x3f,nm:['506f727431','506f727432','506f727433','506f727434',"
        b"'506f727435','4d616e6167656d656e74'],an:0x3f,"
        b"spdc:[0x01,0x01,0x01,0x01,0x01,0x00],"
        b"dpxc:0x3f,fct:0x3f}"
    )
    assert post[3] == {"Content-Type": "text/plain"}


def test_adapter_sets_and_verifies_port_configuration() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    changed_link = link_fixture_payload().replace(b"fct:0x3f", b"fct:0x1f")
    transport = FakeTransport((fixture_payload(), link_fixture_payload(), b"", changed_link))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_port_configuration(PortConfigurationUpdate(number=6, flow_control=False))

    assert result.changed
    assert not result.value.flow_control
    assert result.value.number == 6
    assert transport.requests == [
        ("GET", "/sys.b"),
        ("GET", "/link.b"),
        ("POST", "/link.b"),
        ("GET", "/link.b"),
    ]
    assert transport.request_details[2][2] == (
        b"{en:0x3f,nm:['506f727431','506f727432','506f727433','506f727434',"
        b"'506f727435','534650'],an:0x3f,spdc:[0x01,0x01,0x01,0x01,0x01,0x00],"
        b"dpxc:0x3f,fct:0x1f}"
    )


def test_adapter_skips_post_for_port_configuration_no_op() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport((fixture_payload(), link_fixture_payload()))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_port_configuration(
        PortConfigurationUpdate(number=5, enabled=True, negotiation="auto", flow_control=True)
    )

    assert not result.changed
    assert result.value.number == 5
    assert transport.requests == [("GET", "/sys.b"), ("GET", "/link.b")]


@pytest.mark.parametrize("fixture", [FIXTURE, SYSTEM_220_FIXTURE], ids=["2.19", "2.20"])
@pytest.mark.parametrize(
    ("update", "field"),
    [
        (PortConfigurationUpdate(number=4, enabled=False), b"en"),
        (
            PortConfigurationUpdate(
                number=4,
                negotiation=ForcedPortNegotiation(speed_bps=100_000_000, duplex="full"),
            ),
            b"an",
        ),
    ],
)
def test_active_port_allows_validation_and_verified_configuration(
    fixture: Path, update: PortConfigurationUpdate, field: bytes
) -> None:
    system = fixture.read_bytes()
    identity = identity_from_system(parse_payload(system))
    assert identity is not None
    before = link_fixture_payload()
    after = before.replace(field + b":0x3f", field + b":0x37").replace(b"lnk:0x2f", b"lnk:0x27")
    current = ports_from_link_payload(parse_payload(before), identity)[3]
    assert current.link_up
    transport = FakeTransport((system, before, b"", after))
    tested_plugin = CSS106Plugin(transport_factory=lambda connection: transport)  # type: ignore[arg-type]
    device = PluginRegistry([tested_plugin]).connect(
        identity, DeviceConnection(url="http://192.0.2.1"), FirmwareSafetyPolicy()
    )

    device.validate_port_configuration(update, current=current)
    assert transport.requests == []
    result = device.set_port_configuration(update)

    assert result.changed
    assert result.value == ports_from_link_payload(parse_payload(after), identity)[3]
    assert transport.requests == [
        ("GET", "/sys.b"),
        ("GET", "/link.b"),
        ("POST", "/link.b"),
        ("GET", "/link.b"),
    ]
    assert field + b":0x37" in transport.request_details[2][2]


def test_adapter_rejects_nonexistent_port_before_post() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport((fixture_payload(), link_fixture_payload()))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match="does not exist"):
        adapter.set_port_configuration(
            PortConfigurationUpdate.model_construct(number=7, flow_control=False)
        )

    assert transport.requests == [("GET", "/sys.b"), ("GET", "/link.b")]


def test_adapter_rejects_identity_change_before_port_configuration_post() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    changed_system = fixture_payload().replace(b"322e3139", b"322e3230")
    transport = FakeTransport(changed_system)
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(ProtocolError, match="identity changed"):
        adapter.set_port_configuration(PortConfigurationUpdate(number=5, flow_control=False))

    assert transport.requests == [("GET", "/sys.b")]


def test_adapter_rejects_port_configuration_read_back_mismatch() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(
        (fixture_payload(), link_fixture_payload(), b"", link_fixture_payload())
    )
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(ProtocolError, match="read-back verification"):
        adapter.set_port_configuration(PortConfigurationUpdate(number=5, flow_control=False))


def test_adapter_skips_post_when_port_name_is_already_configured() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport((fixture_payload(), link_fixture_payload()))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_port_name(PortNameUpdate(number=1, name="Port1"))

    assert not result.changed
    assert result.value.name == "Port1"
    assert transport.requests == [("GET", "/sys.b"), ("GET", "/link.b")]


def test_adapter_skips_port_6_name_no_op() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport((fixture_payload(), link_fixture_payload()))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_port_name(PortNameUpdate(number=6, name="SFP"))

    assert not result.changed
    assert result.value.number == 6
    assert transport.requests == [("GET", "/sys.b"), ("GET", "/link.b")]


def test_adapter_rejects_identity_change_before_port_name_post() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    changed_system = fixture_payload().replace(b"322e3139", b"322e3230")
    transport = FakeTransport(changed_system)
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(ProtocolError, match="identity changed"):
        adapter.set_port_name(PortNameUpdate(number=1, name="Uplink"))

    assert transport.requests == [("GET", "/sys.b")]


def test_adapter_rejects_port_name_read_back_mismatch() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(
        (fixture_payload(), link_fixture_payload(), b"", link_fixture_payload())
    )
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(ProtocolError, match="read-back verification"):
        adapter.set_port_name(PortNameUpdate(number=1, name="Uplink"))


@pytest.mark.parametrize(
    "new_password, current_password, expected",
    [
        ("", "", "6414bd2b64166b6271272cf3dd1464ad0f479a5109cdc8e40d14998fdcbef5df"),
        ("new", "old", "7d40892fc4eba7eda72a454d96ec084ccdd2894c51b2fbfe56ac3b1806653869"),
        ("same", "same", "fbd9792ab6d4b90f8bc521bcc8ac0b403e3183d3af15a0ae625c98d208001641"),
        (
            "123456789012345",
            "abcdefghijklmno",
            "3371053543f92285a41bff3236b175ec19dedf0c20a85316e20d130e3e2f9dfa",
        ),
        ("", "old", "7d40892faa8ed0eda72a454d96ec084ccdd2894c51b2fbfe56ac3b1806653869"),
        ("new", "", "647ad85c64166b6271272cf3dd1464ad0f479a5109cdc8e40d14998fdcbef5df"),
        ("new", "päss", "4a6c3e871a981a7d4a29102eded3832e0f396594cce68d53d072b28f22a2881f"),
        (
            "ASCII",
            "密码",
            "5bbb78c6d8a13e9e048bf12a1368f65734085a10755dec0f70bb641e73e3f3767969",
        ),
        (
            "next",
            "🔒old",
            "d8e8dd8396ce5017e6caffc482d401970acf90e6dbc31897f859c4326e2991c5b6d9",
        ),
        (
            "x",
            "😀😀😀😀😀😀😀a",
            "d8efde39d84ade18d831de2dd8bdde4fd8ddde1bd837de5ad846dee427d9fecbcc582940d2551fa3fb8a72b71558",
        ),
    ],
)
def test_password_encoder_matches_independent_ui_vectors(
    new_password: str,
    current_password: str,
    expected: str,
) -> None:
    content = encode_password_update(
        PasswordUpdate(new_password=new_password),
        SecretStr(current_password),
    )

    assert content == f"{{pwd:'{expected}'}}".encode("ascii")


@pytest.mark.parametrize("new_password", ["start\x00end", "delete\x7f"])
def test_password_validator_accepts_ascii_control_and_del_code_units(new_password: str) -> None:
    validate_password_update(PasswordUpdate(new_password=new_password), SecretStr("old"))


@pytest.mark.parametrize(
    "new_password, current_password, message",
    [
        ("x" * (MAX_ADMIN_PASSWORD_UNITS + 1), "old", "new.*cannot exceed"),
        ("new", "x" * (MAX_ADMIN_PASSWORD_UNITS + 1), "current.*cannot exceed"),
        ("pässword", "old", r"new.*U\+0000\.\.U\+007F"),
        ("new", "😀" * 8, "current.*cannot exceed.*UTF-16 code units"),
    ],
)
def test_password_encoder_rejects_invalid_new_and_connection_passwords(
    new_password: str,
    current_password: str,
    message: str,
) -> None:
    update = PasswordUpdate(new_password=new_password)

    with pytest.raises(InvalidOperationError, match=message):
        validate_password_update(update, SecretStr(current_password))
    with pytest.raises(InvalidOperationError, match=message):
        encode_password_update(update, SecretStr(current_password))


def test_adapter_rotates_password_then_verifies_with_copied_new_credentials() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current_transport = FakeTransport(b"")
    new_transport = FakeTransport(fixture_payload())
    transports = iter((current_transport, new_transport))
    connections: list[DeviceConnection] = []

    def transport_factory(connection: DeviceConnection) -> FakeTransport:
        connections.append(connection)
        return next(transports)

    connection = DeviceConnection(
        url="https://192.0.2.1",
        username="admin",
        password="old",
        timeout=4.0,
        verify_tls=False,
    )
    adapter = CSS106Plugin(transport_factory=transport_factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=connection,
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_admin_password(PasswordUpdate(new_password="new"))

    assert result.changed
    assert result.value.identity == identity
    assert result.warnings[0].code == "administrator_credentials_changed"
    assert current_transport.requests == [("POST", "/!pwd.b")]
    assert current_transport.request_details[0][2:] == (
        b"{pwd:'7d40892fc4eba7eda72a454d96ec084ccdd2894c51b2fbfe56ac3b1806653869'}",
        {"Content-Type": "text/plain"},
    )
    assert new_transport.requests == [("GET", "/sys.b")]
    assert len(connections) == 2
    assert connections[0] is connection
    assert connections[1] is not connection
    assert connections[1].url == connection.url
    assert connections[1].username == connection.username
    assert connections[1].timeout == connection.timeout
    assert connections[1].verify_tls == connection.verify_tls
    assert connections[0].password.get_secret_value() == "old"
    assert connections[1].password.get_secret_value() == "new"
    rendered = repr(result) + str(result) + result.model_dump_json()
    assert "old" not in rendered
    assert "{pwd:" not in rendered


def test_adapter_executes_and_verifies_same_password_request() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current_transport = FakeTransport(b"")
    verification_transport = FakeTransport(fixture_payload())
    transports = iter((current_transport, verification_transport))
    adapter = CSS106Plugin(  # type: ignore[arg-type]
        transport_factory=lambda connection: next(transports)
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1", password="same"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_admin_password(PasswordUpdate(new_password="same"))

    assert result.changed
    assert current_transport.requests == [("POST", "/!pwd.b")]
    assert verification_transport.requests == [("GET", "/sys.b")]


def test_adapter_uses_new_connection_for_subsequent_reads_and_writes() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current_transport = FakeTransport(b"")
    verification_transport = FakeTransport(fixture_payload())
    read_transport = FakeTransport(fixture_payload())
    write_transport = FakeTransport((fixture_payload(), b"", renamed_system_payload("Rotated")))
    transports = iter((current_transport, verification_transport, read_transport, write_transport))
    connections: list[DeviceConnection] = []

    def transport_factory(connection: DeviceConnection) -> FakeTransport:
        connections.append(connection)
        return next(transports)

    adapter = CSS106Plugin(transport_factory=transport_factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1", password="before-rotate"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    rotation = adapter.set_admin_password(PasswordUpdate(new_password="after-rotate"))
    read = adapter.get_system_info()
    write = adapter.set_device_name(DeviceNameUpdate(name="Rotated"))

    assert rotation.changed
    assert read.identity == identity
    assert write.changed
    assert write.value.name == "Rotated"
    assert current_transport.requests == [("POST", "/!pwd.b")]
    assert verification_transport.requests == [("GET", "/sys.b")]
    assert read_transport.requests == [("GET", "/sys.b")]
    assert write_transport.requests == [
        ("GET", "/sys.b"),
        ("POST", "/sys.b"),
        ("GET", "/sys.b"),
    ]
    assert [connection.password.get_secret_value() for connection in connections] == [
        "before-rotate",
        "after-rotate",
        "after-rotate",
        "after-rotate",
    ]
    rendered = repr(rotation) + rotation.model_dump_json() + repr(read) + repr(write)
    assert "before-rotate" not in rendered
    assert "after-rotate" not in rendered


def test_adapter_normalizes_password_endpoint_405_without_leaking_secret() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FailingTransport(HttpStatusError(405))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1", password="old-secret"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(PasswordUpdateRejectedError) as error:
        adapter.set_admin_password(PasswordUpdate(new_password="new-secret"))

    assert transport.requests == [("POST", "/!pwd.b")]
    assert "old-secret" not in str(error.value)
    assert "new-secret" not in str(error.value)


def test_adapter_does_not_retry_old_credentials_after_new_authentication_failure() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current_transport = FakeTransport(b"")
    verification_transport = FailingTransport(AuthenticationError("authentication failed"))
    transports = iter((current_transport, verification_transport))
    connections: list[DeviceConnection] = []

    def transport_factory(connection: DeviceConnection) -> FakeTransport:
        connections.append(connection)
        return next(transports)

    adapter = CSS106Plugin(transport_factory=transport_factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1", password="old-secret"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(AuthenticationError, match="authentication failed"):
        adapter.set_admin_password(PasswordUpdate(new_password="new-secret"))

    assert current_transport.requests == [("POST", "/!pwd.b")]
    assert verification_transport.requests == [("GET", "/sys.b")]
    assert [item.password.get_secret_value() for item in connections] == [
        "old-secret",
        "new-secret",
    ]


def test_adapter_requires_exact_identity_with_new_credentials() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current_transport = FakeTransport(b"")
    changed_identity = fixture_payload().replace(b"322e3139", b"322e3230")
    verification_transport = FakeTransport(changed_identity)
    later_read_transport = FakeTransport(fixture_payload())
    transports = iter((current_transport, verification_transport, later_read_transport))
    connections: list[DeviceConnection] = []

    def transport_factory(connection: DeviceConnection) -> FakeTransport:
        connections.append(connection)
        return next(transports)

    adapter = CSS106Plugin(transport_factory=transport_factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1", password="old"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(ProtocolError, match="identity changed"):
        adapter.set_admin_password(PasswordUpdate(new_password="new"))
    adapter.get_system_info()

    assert current_transport.requests == [("POST", "/!pwd.b")]
    assert verification_transport.requests == [("GET", "/sys.b")]
    assert later_read_transport.requests == [("GET", "/sys.b")]
    assert [connection.password.get_secret_value() for connection in connections] == [
        "old",
        "new",
        "old",
    ]


def test_adapter_validates_passwords_before_opening_transport() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    factory_calls = 0

    def transport_factory(connection: DeviceConnection) -> FakeTransport:
        nonlocal factory_calls
        del connection
        factory_calls += 1
        return FakeTransport(b"")

    adapter = CSS106Plugin(transport_factory=transport_factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1", password="x" * 16),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match=r"current.*cannot exceed"):
        adapter.set_admin_password(PasswordUpdate(new_password="valid"))
    assert factory_calls == 0


@pytest.mark.parametrize("fixture", [FIXTURE, SYSTEM_220_FIXTURE], ids=["2.19", "2.20"])
def test_adapter_sets_device_name_with_one_complete_system_post_and_verifies_it(
    fixture: Path,
) -> None:
    before = fixture.read_bytes()
    identity = identity_from_system(parse_payload(before))
    assert identity is not None
    after = renamed_system_payload("Core Switch", fixture)
    transport = FakeTransport((before, b"", after, after))
    tested_plugin = CSS106Plugin(transport_factory=lambda connection: transport)  # type: ignore[arg-type]
    registry = PluginRegistry([tested_plugin])
    adapter = registry.connect(
        identity, DeviceConnection(url="http://192.0.2.1"), FirmwareSafetyPolicy()
    )

    result = adapter.set_device_name(DeviceNameUpdate(name="Core Switch"))

    assert result.changed
    assert result.value.identity == identity
    assert result.value.name == "Core Switch"
    assert result.value.igmp is not None
    assert not result.value.igmp.querier_configured
    assert transport.requests == [
        ("GET", "/sys.b"),
        ("POST", "/sys.b"),
        ("GET", "/sys.b"),
    ]
    assert transport.request_details[1][2:] == (
        b"{iptp:0x00,sip:0x0158a8c0,amac:'000000000000',"
        b"id:'436f726520537769746368',alla:0x00,allm:0x00,allp:0x3f,"
        b"avln:0x00,ivl:0x00,igmp:0x00,igmq:0x00,igfl:0x00,igve:0x00,pdsc:0x3f}",
        {"Content-Type": "text/plain"},
    )
    repeated = adapter.set_device_name(DeviceNameUpdate(name="Core Switch"))
    assert not repeated.changed
    assert transport.requests[3:] == [("GET", "/sys.b")]


def test_adapter_skips_device_name_post_when_already_configured() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(fixture_payload())
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_device_name(DeviceNameUpdate(name="Office Switch"))

    assert not result.changed
    assert result.value.name == "Office Switch"
    assert transport.requests == [("GET", "/sys.b")]


def test_adapter_rejects_device_name_identity_or_read_back_mismatch() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    changed_identity = fixture_payload().replace(b"322e3139", b"322e3230")
    transport = FakeTransport(changed_identity)
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(ProtocolError, match="identity changed"):
        adapter.set_device_name(DeviceNameUpdate(name="Core Switch"))
    assert transport.requests == [("GET", "/sys.b")]

    transport = FakeTransport((fixture_payload(), b"", fixture_payload()))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(ProtocolError, match="read-back verification"):
        adapter.set_device_name(DeviceNameUpdate(name="Core Switch"))


def test_adapter_validates_device_name_before_transport() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(fixture_payload())
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match="printable Unicode"):
        adapter.set_device_name(DeviceNameUpdate(name="Core\nSwitch"))
    assert transport.requests == []


def test_adapter_sets_system_configuration_with_baseline_and_full_readback() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    before = system_info_from_payload(parse_payload(fixture_payload()), identity)
    transport = FakeTransport((fixture_payload(), b"", configured_system_payload()))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_system_configuration(
        system_configuration_update(), expected_current=before
    )

    assert result.changed
    assert result.value.name == "Core Switch"
    assert result.value.static_ip == "192.0.2.10"
    assert result.value.management is not None
    assert result.value.management.admin_mac_address == "02:00:00:00:00:05"
    assert result.value.management.allowed_port_numbers == (1, 2, 6)
    assert result.value.igmp is not None
    assert result.value.igmp.version.value == "v3"
    assert result.value.discovery_protocol_port_numbers == (1, 6)
    assert result.warnings[0].code == "management_lockout_risk"
    assert "admin MAC unset -> 02:00:00:00:00:05" in result.warnings[0].message
    assert "allow from any -> 198.51.100.0/24" in result.warnings[0].message
    assert "allowed ports 1,2,3,4,5,6 -> 1,2,6" in result.warnings[0].message
    assert "outcome uncertain" in result.warnings[0].message
    assert transport.requests == [("GET", "/sys.b"), ("POST", "/sys.b"), ("GET", "/sys.b")]
    assert transport.request_details[1][2:] == (
        SYSTEM_WRITE_FIXTURE.read_bytes().strip(),
        {"Content-Type": "text/plain"},
    )


def test_adapter_system_configuration_stale_noop_and_readback_guards() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    before = system_info_from_payload(parse_payload(fixture_payload()), identity)

    no_op_transport = FakeTransport(fixture_payload())
    no_op_adapter = CSS106Plugin(
        transport_factory=lambda connection: no_op_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    no_op = no_op_adapter.set_system_configuration(
        SystemConfigurationUpdate(name="Office Switch"), expected_current=before
    )
    assert not no_op.changed
    assert no_op_transport.requests == [("GET", "/sys.b")]

    stale_transport = FakeTransport(fixture_payload())
    stale_adapter = CSS106Plugin(
        transport_factory=lambda connection: stale_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(InvalidOperationError, match="changed since the expected baseline"):
        stale_adapter.set_system_configuration(
            SystemConfigurationUpdate(name="Core Switch"),
            expected_current=before.model_copy(update={"name": "Stale"}),
        )
    assert stale_transport.requests == [("GET", "/sys.b")]

    mismatch_transport = FakeTransport((fixture_payload(), b"", fixture_payload()))
    mismatch_adapter = CSS106Plugin(
        transport_factory=lambda connection: mismatch_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(ProtocolError, match="complete-object read-back"):
        mismatch_adapter.set_system_configuration(
            SystemConfigurationUpdate(name="Core Switch"), expected_current=before
        )


def test_adapter_validates_system_masks_and_authorizes_management_reconnects() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    transport = FakeTransport(fixture_payload())
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    adapter.validate_system_configuration(
        SystemConfigurationUpdate(allowed_port_numbers=(1, 2)), current=current
    )
    assert current.management is not None
    unsafe_current = current.model_copy(
        update={
            "management": current.management.model_copy(update={"allowed_port_numbers": (1, 2)})
        }
    )
    adapter.validate_system_configuration(
        SystemConfigurationUpdate(name="Core Switch"), current=unsafe_current
    )
    adapter.validate_system_configuration(
        SystemConfigurationUpdate(igmp_fast_leave_port_numbers=(6,)), current=current
    )
    adapter.validate_system_configuration(
        SystemConfigurationUpdate(allowed_vlan_id=10), current=current
    )
    adapter.validate_system_configuration(
        SystemConfigurationUpdate(address_mode="static"), current=current
    )
    adapter.validate_system_configuration(
        SystemConfigurationUpdate(allowed_vlan_id="unset"), current=current
    )
    adapter.validate_system_configuration(
        SystemConfigurationUpdate(static_ip="192.0.2.10"), current=current
    )
    assert transport.requests == []


@pytest.mark.parametrize(
    "address",
    ["0.0.0.0", "127.0.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255"],
)
def test_adapter_rejects_unusable_constructed_static_ip_before_transport(address: str) -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    connections: list[DeviceConnection] = []

    def factory(connection: DeviceConnection) -> FakeTransport:
        connections.append(connection)
        return FakeTransport(fixture_payload())

    adapter = CSS106Plugin(transport_factory=factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    update = SystemConfigurationUpdate.model_construct(static_ip=address)

    with pytest.raises(InvalidOperationError, match="usable unicast IPv4"):
        adapter.set_system_configuration(update, expected_current=current)

    assert connections == []


def test_adapter_derives_static_readback_url_and_updates_connection() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    old_transport = FakeTransport((fixture_payload(), b""))
    after_payload = system_payload_with(
        (b"iptp:0x00", b"iptp:0x01"),
        (b"sip:0x0158a8c0", b"sip:0x0a0200c0"),
    )
    readback_transport = FakeTransport(after_payload)
    later_transport = FakeTransport(after_payload)
    transports = iter((old_transport, readback_transport, later_transport))
    connections: list[DeviceConnection] = []

    def factory(connection: DeviceConnection) -> FakeTransport:
        if connections:
            assert old_transport.closed
        connections.append(connection)
        return next(transports)

    adapter = CSS106Plugin(transport_factory=factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1:8080"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_system_configuration(
        SystemConfigurationUpdate(address_mode="static", static_ip="192.0.2.10"),
        expected_current=current,
    )
    later = adapter.get_system_info()

    assert result.changed
    assert result.value.static_ip == "192.0.2.10"
    assert later.static_ip == "192.0.2.10"
    assert [str(connection.url) for connection in connections] == [
        "http://192.168.88.1:8080/",
        "http://192.0.2.10:8080/",
        "http://192.0.2.10:8080/",
    ]
    assert old_transport.requests == [("GET", "/sys.b"), ("POST", "/sys.b")]
    assert readback_transport.requests == [("GET", "/sys.b")]


def test_adapter_reconnects_same_ip_address_mode_change() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    after_payload = system_payload_with((b"iptp:0x00", b"iptp:0x01"))
    transports = iter((FakeTransport((fixture_payload(), b"")), FakeTransport(after_payload)))
    urls: list[str] = []

    def factory(connection: DeviceConnection) -> FakeTransport:
        urls.append(str(connection.url))
        return next(transports)

    adapter = CSS106Plugin(transport_factory=factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_system_configuration(
        SystemConfigurationUpdate(address_mode="static"),
        expected_current=current,
        readback_url="http://192.168.88.1",
    )

    assert result.value.management is not None
    assert result.value.management.address_mode is AddressMode.STATIC
    assert urls == ["http://192.168.88.1/", "http://192.168.88.1/"]


def test_adapter_reconnects_active_dhcp_fallback_static_ip_change() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    after_payload = system_payload_with(
        (b"ip:0x0158a8c0", b"ip:0x0a0200c0"),
        (b"sip:0x0158a8c0", b"sip:0x0a0200c0"),
    )
    transports = iter((FakeTransport((fixture_payload(), b"")), FakeTransport(after_payload)))
    urls: list[str] = []

    def factory(connection: DeviceConnection) -> FakeTransport:
        urls.append(str(connection.url))
        return next(transports)

    adapter = CSS106Plugin(transport_factory=factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_system_configuration(
        SystemConfigurationUpdate(static_ip="192.0.2.10"), expected_current=current
    )

    assert result.value.management is not None
    assert result.value.management.address_mode is AddressMode.DHCP_WITH_FALLBACK
    assert result.value.static_ip == "192.0.2.10"
    assert "active static IP 192.168.88.1 -> 192.0.2.10" in result.warnings[0].message
    assert urls == ["http://192.168.88.1/", "http://192.0.2.10/"]


def test_adapter_static_target_rejects_explicit_url_override_before_transport() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    connections: list[DeviceConnection] = []

    def factory(connection: DeviceConnection) -> FakeTransport:
        connections.append(connection)
        return FakeTransport(fixture_payload())

    adapter = CSS106Plugin(transport_factory=factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match="deterministic URL"):
        adapter.set_system_configuration(
            SystemConfigurationUpdate(address_mode="static"),
            expected_current=current,
            readback_url="http://192.0.2.10",
        )

    assert connections == []


def test_adapter_requires_explicit_dhcp_readback_and_uses_it() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    static_payload = system_payload_with((b"iptp:0x00", b"iptp:0x01"))
    current = system_info_from_payload(parse_payload(static_payload), identity)
    transports = iter((FakeTransport((static_payload, b"")), FakeTransport(fixture_payload())))
    urls: list[str] = []

    def factory(connection: DeviceConnection) -> FakeTransport:
        urls.append(str(connection.url))
        return next(transports)

    adapter = CSS106Plugin(transport_factory=factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(InvalidOperationError, match="explicit readback_url"):
        adapter.validate_system_configuration(
            SystemConfigurationUpdate(address_mode="dhcp_with_fallback"), current=current
        )

    result = adapter.set_system_configuration(
        SystemConfigurationUpdate(address_mode="dhcp_with_fallback"),
        expected_current=current,
        readback_url="http://192.168.88.1",
    )

    assert result.value.management is not None
    assert result.value.management.address_mode is AddressMode.DHCP_WITH_FALLBACK
    assert urls == ["http://192.168.88.1/", "http://192.168.88.1/"]


def test_adapter_management_vlan_reconnect_warns_and_reads_current_url() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    after_payload = system_payload_with((b"avln:0x0000", b"avln:0x01"))
    transports = iter((FakeTransport((fixture_payload(), b"")), FakeTransport(after_payload)))
    urls: list[str] = []

    def factory(connection: DeviceConnection) -> FakeTransport:
        urls.append(str(connection.url))
        return next(transports)

    adapter = CSS106Plugin(transport_factory=factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_system_configuration(
        SystemConfigurationUpdate(allowed_vlan_id=1), expected_current=current
    )

    assert result.value.management is not None
    assert result.value.management.allowed_vlan_id == 1
    assert result.warnings[0].code == "management_lockout_risk"
    assert "management VLAN unset -> 1" in result.warnings[0].message
    assert urls == ["http://192.168.88.1/", "http://192.168.88.1/"]


def test_adapter_sets_admin_mac_through_same_url_reconnect() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    configured_payload = system_payload_with((b"amac:'000000000000'", b"amac:'020000000001'"))
    transports = iter((FakeTransport((fixture_payload(), b"")), FakeTransport(configured_payload)))
    connections: list[DeviceConnection] = []

    def factory(connection: DeviceConnection) -> FakeTransport:
        connections.append(connection)
        return next(transports)

    adapter = CSS106Plugin(transport_factory=factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_system_configuration(
        SystemConfigurationUpdate(admin_mac_address="02:00:00:00:00:01"),
        expected_current=current,
    )

    assert result.value.management is not None
    assert result.value.management.admin_mac_address == "02:00:00:00:00:01"
    assert [str(connection.url) for connection in connections] == [
        "http://192.168.88.1/",
        "http://192.168.88.1/",
    ]


def test_adapter_clears_admin_mac_through_same_url_after_post_connection_reset() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    configured_payload = system_payload_with((b"amac:'000000000000'", b"amac:'020000000001'"))
    current = system_info_from_payload(parse_payload(configured_payload), identity)
    update = SystemConfigurationUpdate(admin_mac_address="unset")
    _, desired = encode_system_configuration_update(
        parse_payload(configured_payload), identity, update
    )
    assert desired == system_configuration_write_state_from_payload(
        parse_payload(fixture_payload()), identity
    )
    post_transport = PostFailingTransport(
        configured_payload, TransportError("connection reset by reboot")
    )
    transports = iter((post_transport, FakeTransport(fixture_payload())))
    connections: list[DeviceConnection] = []

    def factory(connection: DeviceConnection) -> FakeTransport:
        connections.append(connection)
        return next(transports)

    adapter = CSS106Plugin(transport_factory=factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_system_configuration(update, expected_current=current)

    assert result.changed
    assert result.value.identity == current.identity
    assert result.value.serial_number == current.serial_number
    assert result.value.mac_address == current.mac_address
    assert result.value.management is not None
    assert result.value.management.admin_mac_address is None
    assert [str(connection.url) for connection in connections] == [
        "http://192.168.88.1/",
        "http://192.168.88.1/",
    ]
    assert post_transport.requests == [("GET", "/sys.b"), ("POST", "/sys.b")]


def test_adapter_management_readback_retries_without_another_write(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    after_payload = system_payload_with((b"iptp:0x00", b"iptp:0x01"))
    old_transport = FakeTransport((fixture_payload(), b""))
    transports = iter(
        (
            old_transport,
            FailingTransport(TransportError("ARP transition")),
            FailingTransport(TransportError("ARP transition")),
            FakeTransport(after_payload),
        )
    )
    sleeps: list[float] = []
    monkeypatch.setattr("swos_device_css106.adapter.sleep", sleeps.append)
    adapter = CSS106Plugin(transport_factory=lambda connection: next(transports)).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_system_configuration(
        SystemConfigurationUpdate(address_mode="static"), expected_current=current
    )

    assert result.changed
    assert old_transport.requests.count(("POST", "/sys.b")) == 1
    assert sleeps == [1.0, 1.0]


@pytest.mark.parametrize(
    "error",
    [
        AuthenticationError("rejected"),
        HttpStatusError(500),
        ProtocolError("invalid response"),
    ],
)
def test_adapter_propagates_definitive_post_failure_without_polling(error: Exception) -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    transport = PostFailingTransport(fixture_payload(), error)
    connections: list[DeviceConnection] = []

    def factory(connection: DeviceConnection) -> FakeTransport:
        connections.append(connection)
        return transport

    adapter = CSS106Plugin(transport_factory=factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(type(error)):
        adapter.set_system_configuration(
            SystemConfigurationUpdate(address_mode="static"), expected_current=current
        )

    assert connections == [DeviceConnection(url="http://192.168.88.1")]
    assert transport.requests == [("GET", "/sys.b"), ("POST", "/sys.b")]


def test_adapter_polls_after_ambiguous_post_transport_loss() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    after_payload = system_payload_with((b"iptp:0x00", b"iptp:0x01"))
    transports = iter(
        (
            PostFailingTransport(fixture_payload(), TransportError("response lost")),
            FakeTransport(after_payload),
        )
    )
    adapter = CSS106Plugin(transport_factory=lambda connection: next(transports)).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_system_configuration(
        SystemConfigurationUpdate(address_mode="static"), expected_current=current
    )

    assert result.changed


@pytest.mark.parametrize(
    "identity_replacement",
    [
        (b"sid:'5445535431323334'", b"sid:'5445535439393939'"),
        (b"mac:'020000000001'", b"mac:'020000000099'"),
    ],
)
def test_adapter_rejects_changed_physical_identity_before_connection_swap(
    identity_replacement: tuple[bytes, bytes], monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    after_payload = system_payload_with(
        (b"iptp:0x00", b"iptp:0x01"),
        (b"sip:0x0158a8c0", b"sip:0x0a0200c0"),
        identity_replacement,
    )
    old_transport = FakeTransport((fixture_payload(), b""))
    changed_identity_transport = FakeTransport(after_payload)
    calls = 0

    def factory(connection: DeviceConnection) -> FakeTransport:
        nonlocal calls
        calls += 1
        return old_transport if calls == 1 else changed_identity_transport

    monkeypatch.setattr("swos_device_css106.adapter.sleep", lambda seconds: None)
    adapter = CSS106Plugin(transport_factory=factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(ManagementStateUncertainError) as error:
        adapter.set_system_configuration(
            SystemConfigurationUpdate(address_mode="static", static_ip="192.0.2.10"),
            expected_current=current,
        )

    assert isinstance(error.value.__cause__, ProtocolError)
    assert "physical identity changed" in str(error.value.__cause__)
    assert str(adapter._connection.url) == "http://192.168.88.1/"


def test_adapter_management_readback_failure_is_uncertain_and_keeps_connection(
    monkeypatch,
) -> None:  # type: ignore[no-untyped-def]
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    old_transport = FakeTransport((fixture_payload(), b""))
    transports = iter(
        (
            old_transport,
            *(
                FailingTransport(TransportError("unreachable"))
                for _ in range(MANAGEMENT_READBACK_ATTEMPTS)
            ),
        )
    )
    connections: list[DeviceConnection] = []

    def factory(connection: DeviceConnection) -> FakeTransport:
        connections.append(connection)
        return next(transports)

    monkeypatch.setattr("swos_device_css106.adapter.sleep", lambda seconds: None)
    adapter = CSS106Plugin(transport_factory=factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(ManagementStateUncertainError, match=r"do not retry.*manual reset"):
        adapter.set_system_configuration(
            SystemConfigurationUpdate(address_mode="static", static_ip="192.0.2.10"),
            expected_current=current,
        )

    assert old_transport.requests.count(("POST", "/sys.b")) == 1
    assert str(adapter._connection.url) == "http://192.168.88.1/"
    assert len(connections) == MANAGEMENT_READBACK_ATTEMPTS + 1


@pytest.mark.parametrize(
    "readback_url",
    [
        "https://192.0.2.10",
        "http://192.0.2.10:8080",
        "http://user:do-not-leak@192.0.2.10",
        "http://192.0.2.10/device",
        "http://192.0.2.10?target=device",
        "http://192.0.2.10?",
        "http://192.0.2.10#device",
        "http://192.0.2.10#",
        "http://192.0.2.10\\@198.51.100.10",
        "http://192.0.2.10%5C@198.51.100.10",
        "HTTP://192.0.2.10",
        " http://192.0.2.10 ",
    ],
)
def test_adapter_rejects_unsafe_readback_url_before_transport(readback_url: str) -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    connections: list[DeviceConnection] = []

    def factory(connection: DeviceConnection) -> FakeTransport:
        connections.append(connection)
        return FakeTransport(fixture_payload())

    adapter = CSS106Plugin(transport_factory=factory).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.168.88.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError) as error:
        adapter.set_system_configuration(
            SystemConfigurationUpdate(allowed_vlan_id=1),
            expected_current=current,
            readback_url=readback_url,
        )

    assert "do-not-leak" not in str(error.value)
    assert connections == []


def test_readback_url_validation_returns_the_validated_canonical_bare_url() -> None:
    original = DeviceConnection(url="http://192.0.2.1").url

    validated = _validate_readback_url("http://192.0.2.10", original_url=original)

    assert str(validated) == "http://192.0.2.10/"
    assert validated.host == "192.0.2.10"


def test_static_readback_url_replacement_brackets_ipv6_and_preserves_port() -> None:
    original = DeviceConnection(url="https://192.0.2.1:8443").url

    assert str(_replace_url_host(original, "2001:db8::10")) == "https://[2001:db8::10]:8443/"


def test_adapter_rejects_static_ip_staging_in_dhcp_only_mode() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = system_info_from_payload(parse_payload(fixture_payload()), identity)
    assert current.management is not None
    current = current.model_copy(
        update={
            "management": current.management.model_copy(
                update={"address_mode": AddressMode.DHCP_ONLY}
            )
        }
    )
    transport = FakeTransport(fixture_payload())
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match="only in DHCP-with-fallback mode"):
        adapter.set_system_configuration(
            SystemConfigurationUpdate(static_ip="192.0.2.10"), expected_current=current
        )

    assert transport.requests == []


def test_shared_decoder_model_gates_rb260gsp_health_and_poe_fields() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    poe_identity = identity.model_copy(
        update={"product_code": "CSS106-1G-4P-1S", "marketing_name": "RB260GSP"}
    )
    system_data = parse_payload(fixture_payload())
    system_data["volt"] = 242
    system_data["temp"] = 0xFFFFFFF6
    system_data["lcbl"] = 1
    link_data = parse_payload(link_fixture_payload())
    link_data["poe"] = [0, 1, 2, 3, 1, 0]
    link_data["prio"] = [0, 1, 2, 3, 0, 0]
    link_data["poes"] = [0, 2, 3, 4, 10, 0]
    link_data["curr"] = [0, 100, 200, 300, 400, 0]
    link_data["pwr"] = [0, 10, 20, 30, 40, 0]

    system = system_info_from_payload(system_data, poe_identity)
    ports = ports_from_link_payload(link_data, poe_identity)

    assert system.health is not None
    assert system.health.input_voltage_volts == 24.2
    assert system.health.temperature_celsius == -10
    assert system.health.poe_in_long_cable
    assert ports[0].poe_mode is None
    assert ports[1].poe_mode is not None
    assert ports[1].poe_mode.value == "auto"
    assert ports[1].poe_priority == 2
    assert ports[1].poe_status is not None
    assert ports[1].poe_status.value == "waiting_for_load"
    assert ports[1].poe_current_ma == 100
    assert ports[1].poe_power_watts == 1
    assert ports[5].poe_mode is None

    adapter = CSS106Plugin().create(
        identity=poe_identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(allow_untested_firmware_writes=True),
        support=None,
    )
    assert not adapter.capabilities.supports("port_name_write")
    assert not adapter.capabilities.supports("port_configuration_write")
    assert not adapter.capabilities.supports("device_name_write")
    assert not adapter.capabilities.supports("rstp_port_enable_write")
    assert not adapter.capabilities.supports("rstp_bridge_write")
    assert not adapter.capabilities.supports("forwarding_port_policy_write")
    assert not adapter.capabilities.supports("forwarding_matrix_write")
    assert not adapter.capabilities.supports("forwarding_mirroring_write")
    assert not adapter.capabilities.supports("vlan_port_policy_write")
    assert not adapter.capabilities.supports("vlan_table_write")
    assert not adapter.capabilities.supports("snmp_metadata_write")
    assert not adapter.capabilities.supports("static_hosts_write")
    assert not adapter.capabilities.supports("acl_write")


def test_adapter_validates_port_name_before_no_op_or_transport() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport((fixture_payload(), renamed_link_payload("Port1")))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match="printable Unicode"):
        adapter.set_port_name(PortNameUpdate(number=1, name="Port\n1"))

    assert transport.requests == []


def test_adapter_normalizes_cumulative_port_statistics() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(stats_fixture_payload())
    tested_plugin = CSS106Plugin(transport_factory=lambda connection: transport)  # type: ignore[arg-type]
    adapter = tested_plugin.create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=tested_plugin.support_records()[0],
    )

    statistics = adapter.get_port_statistics()

    assert len(statistics) == 6
    assert statistics[0].rx_bytes == 0x10
    assert statistics[1].rx_bytes == 0x100000020
    assert statistics[2].tx_bytes == 0x100000300
    assert statistics[1].rx_errors == 1
    assert statistics[2].tx_errors == 2
    assert statistics[0].rates.rx_bits_per_second == 100
    assert statistics[0].rates.rx_packets_per_second == 100
    assert statistics[0].traffic.rx_unicast_packets == 0x100000001
    assert statistics[1].traffic.tx_unicast_packets == 0x100000014
    assert statistics[0].rx_sizes.frames_64_bytes == 1
    assert statistics[0].tx_sizes.frames_1519_to_max_bytes == 17
    assert statistics[0].detailed_errors.rx_fcs_errors == 2
    assert statistics[0].detailed_errors.tx_late_collisions == 17
    assert transport.requests == [("GET", "/!stats.b")]


def test_adapter_normalizes_sfp_diagnostics() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(sfp_fixture_payload())
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    info = adapter.get_sfp()

    assert info.vendor == "Test Optics"
    assert info.media_type == "multi-mode fiber"
    assert info.temperature_celsius == 25
    assert info.supply_voltage_volts == 3.3
    assert info.tx_power_dbm == 0
    assert info.rx_power_dbm == -10
    assert transport.requests == [("GET", "/sfp.b")]


def test_sfp_decoder_handles_absent_module_and_signed_temperature() -> None:
    data = parse_payload(sfp_fixture_payload())
    for field in ("vnd", "pnr", "rev", "ser", "dat", "typ"):
        data[field] = ""
    data["tmp"] = 0xFFFFFF80
    data["vcc"] = 0
    data["tbs"] = 0
    data["tpw"] = 0
    data["rpw"] = 0

    info = sfp_from_payload(data)

    assert info.vendor is None
    assert info.temperature_celsius is None
    assert info.supply_voltage_volts is None
    assert info.tx_power_dbm is None


def test_adapter_normalizes_forwarding_policy() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(forwarding_fixture_payload())
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    info = adapter.get_forwarding()

    assert info.mirror_target_port == 1
    assert info.ports[0].destination_port_numbers == (2, 3, 4, 5, 6)
    assert info.ports[0].egress_rate_limit_bps is None
    assert transport.requests == [("GET", "/fwd.b")]

    data = parse_payload(forwarding_fixture_payload())
    data["mrto"] = 3
    with pytest.raises(ProtocolError, match="at most one"):
        forwarding_from_payload(data, identity)


def test_forwarding_policy_encoder_posts_complete_group_for_port_6() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None

    content, desired = encode_forwarding_port_policy_update(
        parse_payload(forwarding_fixture_payload()),
        identity,
        ForwardingPortPolicyUpdate(
            number=6,
            lock=True,
            lock_on_first=True,
            egress_rate_limit_bps=1_000_000,
        ),
    )

    assert content == (
        b"{fp1:0x3e,fp2:0x3d,fp3:0x3b,fp4:0x37,fp5:0x2f,fp6:0x1f,"
        b"lck:0x20,lckf:0x20,imr:0x00,omr:0x00,mrto:0x01,"
        b"or:[0x00000000,0x00000000,0x00000000,0x00000000,0x00000000,0x000f4240]}"
    )
    assert desired.destination_masks[5] == 0x1F
    assert desired.destination_masks[4] & 0x20
    assert desired.egress_rates[5] == 1_000_000


def test_forwarding_encoders_manage_every_port_6_relationship() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    data = parse_payload(forwarding_fixture_payload())

    content, desired = encode_forwarding_matrix_update(
        data,
        identity,
        ForwardingMatrixUpdate(number=5, destination_port_numbers=(2, 3, 4, 6)),
    )
    assert b"fp5:0x2e" in content
    assert b"fp6:0x1f" in content
    assert desired.destination_masks[5] == 0x1F

    without_port_6, desired_without_port_6 = encode_forwarding_matrix_update(
        data,
        identity,
        ForwardingMatrixUpdate(number=5, destination_port_numbers=(1, 2, 3, 4)),
    )
    source_port_6, source_desired = encode_forwarding_matrix_update(
        data,
        identity,
        ForwardingMatrixUpdate(number=6, destination_port_numbers=(1, 2, 3, 4, 5)),
    )
    mirror_source, source_mirror_desired = encode_forwarding_mirroring_update(
        data,
        identity,
        ForwardingMirroringUpdate(source_port_number=6, mirror_ingress=True),
    )
    mirror_target, target_mirror_desired = encode_forwarding_mirroring_update(
        data,
        identity,
        ForwardingMirroringUpdate(source_port_number=5, mirror_target_port=6),
    )

    assert parse_payload(without_port_6)["fp5"] == 0x0F
    assert desired_without_port_6.destination_masks[4] == 0x0F
    assert parse_payload(source_port_6)["fp6"] == 0x1F
    assert source_desired.destination_masks[5] == 0x1F
    assert parse_payload(mirror_source)["imr"] == 0x20
    assert source_mirror_desired.mirror_ingress_mask == 0x20
    assert parse_payload(mirror_target)["mrto"] == 0x20
    assert target_mirror_desired.mirror_target_mask == 0x20

    port_6_mirror = parse_payload(forwarding_fixture_payload())
    port_6_mirror["imr"] = 0x20
    mirrored_content, mirrored_desired = encode_forwarding_port_policy_update(
        port_6_mirror,
        identity,
        ForwardingPortPolicyUpdate(number=5, lock=True),
    )
    assert parse_payload(mirrored_content)["imr"] == 0x20
    assert mirrored_desired.lock_mask == 0x10


def test_adapter_sets_forwarding_policy_with_stale_noop_and_readback_guards() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    before = forwarding_from_payload(parse_payload(forwarding_fixture_payload()), identity)
    changed_payload = updated_forwarding_payload(lock=b"10")
    transport = FakeTransport(
        (fixture_payload(), forwarding_fixture_payload(), b"", changed_payload)
    )
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_forwarding_port_policy(
        ForwardingPortPolicyUpdate(number=5, lock=True), expected_current=before
    )

    assert result.changed
    assert result.value.ports[4].lock
    assert transport.requests == [
        ("GET", "/sys.b"),
        ("GET", "/fwd.b"),
        ("POST", "/fwd.b"),
        ("GET", "/fwd.b"),
    ]
    assert transport.request_details[2][2] == (
        b"{fp1:0x3e,fp2:0x3d,fp3:0x3b,fp4:0x37,fp5:0x2f,fp6:0x1f,"
        b"lck:0x10,lckf:0x00,imr:0x00,omr:0x00,mrto:0x01,"
        b"or:[0x00000000,0x00000000,0x00000000,0x00000000,0x00000000,0x00000000]}"
    )

    no_op_transport = FakeTransport((fixture_payload(), forwarding_fixture_payload()))
    no_op_adapter = CSS106Plugin(
        transport_factory=lambda connection: no_op_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    no_op = no_op_adapter.set_forwarding_port_policy(
        ForwardingPortPolicyUpdate(number=5, lock=False), expected_current=before
    )
    assert not no_op.changed
    assert no_op_transport.requests == [("GET", "/sys.b"), ("GET", "/fwd.b")]

    stale_transport = FakeTransport((fixture_payload(), forwarding_fixture_payload()))
    stale_adapter = CSS106Plugin(
        transport_factory=lambda connection: stale_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(InvalidOperationError, match="changed since the expected baseline"):
        stale_adapter.set_forwarding_port_policy(
            ForwardingPortPolicyUpdate(number=5, lock=True),
            expected_current=before.model_copy(update={"mirror_target_port": None}),
        )
    assert stale_transport.requests == [("GET", "/sys.b"), ("GET", "/fwd.b")]

    mismatch_transport = FakeTransport(
        (fixture_payload(), forwarding_fixture_payload(), b"", forwarding_fixture_payload())
    )
    mismatch_adapter = CSS106Plugin(
        transport_factory=lambda connection: mismatch_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(ProtocolError, match="complete-group read-back"):
        mismatch_adapter.set_forwarding_port_policy(
            ForwardingPortPolicyUpdate(number=5, lock=True), expected_current=before
        )


def test_forwarding_cleanup_rejects_concurrent_change_after_verified_mutation() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    expected_post_payload = updated_forwarding_payload(lock=b"10")
    expected_post = forwarding_from_payload(parse_payload(expected_post_payload), identity)
    concurrent_payload = updated_forwarding_payload(lock=b"10", lock_on_first=b"01")
    transport = FakeTransport((fixture_payload(), concurrent_payload))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match="changed since the expected baseline"):
        adapter.set_forwarding_port_policy(
            ForwardingPortPolicyUpdate(number=5, lock=False),
            expected_current=expected_post,
        )

    assert transport.requests == [("GET", "/sys.b"), ("GET", "/fwd.b")]


def test_adapter_normalizes_dynamic_igmp_groups() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(igmp_fixture_payload())
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    groups = adapter.get_igmp_groups()

    assert groups[0].address == "239.1.2.3"
    assert groups[0].vlan_id == 10
    assert groups[0].port_numbers == (1, 3)
    assert groups[1].port_numbers == (6,)
    assert transport.requests == [("GET", "/!igmp.b")]

    with pytest.raises(ProtocolError, match="IGMP row 0 must be an object"):
        igmp_groups_from_payload([1], identity)

    rows = parse_table_payload(igmp_fixture_payload())
    assert isinstance(rows[0], dict)
    rows[0]["addr"] = 0x010200C0
    with pytest.raises(ProtocolError, match="invalid values"):
        igmp_groups_from_payload(rows, identity)

    rows = parse_table_payload(igmp_fixture_payload())
    assert isinstance(rows[0], dict)
    rows[0]["prts"] = 0
    with pytest.raises(ProtocolError, match="invalid values"):
        igmp_groups_from_payload(rows, identity)


def test_adapter_normalizes_acl_rules_and_drop_action() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(acl_fixture_payload())
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    rules = adapter.get_acl_rules()

    assert rules[0].source_ip == "192.0.2.0"
    assert rules[0].destination_ip == "198.51.100.1"
    assert rules[0].redirect_port_numbers == (6,)
    assert not rules[0].drop
    assert rules[0].dscp is None
    assert rules[0].set_vlan_id == 100
    assert rules[1].drop
    assert rules[1].source_mac is None
    assert transport.requests == [("GET", "/acl.b")]

    with pytest.raises(ProtocolError, match=f"exceeds {MAX_ACL_RULES}"):
        acl_rules_from_payload([{}] * (MAX_ACL_RULES + 1), identity)


def test_acl_encoder_emits_exact_ordered_table_and_supports_port_6_ingress() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    rules = acl_rules_from_payload(parse_table_payload(acl_fixture_payload()), identity)

    content = encode_acl_rules((rules[0],), identity)

    assert encode_acl_rules((), identity) == b"[]"
    first_row = acl_fixture_payload().strip()[1:].split(b"},{", 1)[0]
    expected = b"[" + first_row + b"}]"
    expected = expected.replace(b"smac:'000000000000',", b"")
    expected = expected.replace(b"dmac:'000000000000',", b"")
    assert content == expected
    zero_rule = type(rules[0]).model_validate(
        {
            **rules[0].model_dump(mode="python"),
            "source_mac": "00:00:00:00:00:00",
            "destination_mac": "00:00:00:00:00:00",
            "source_ip": "0.0.0.0",
            "destination_ip": "0.0.0.0",
        }
    )
    assert zero_rule.source_mac is None
    assert zero_rule.destination_mac is None
    assert zero_rule.source_ip is None
    assert zero_rule.destination_ip is None
    assert acl_rules_from_payload(
        parse_table_payload(encode_acl_rules((zero_rule,), identity)), identity
    ) == (zero_rule,)
    encoded_rules = encode_acl_rules(rules, identity)
    assert acl_rules_from_payload(parse_table_payload(encoded_rules), identity) == rules
    assert isinstance(parse_table_payload(encoded_rules)[1], dict)
    assert parse_table_payload(encoded_rules)[1]["frm"] & 0x20
    with pytest.raises(InvalidOperationError, match="consecutive"):
        encode_acl_rules((rules[0].model_copy(update={"number": 2}),), identity)
    with pytest.raises(InvalidOperationError, match=f"cannot exceed {MAX_ACL_RULES}"):
        encode_acl_rules(tuple(rules[0] for _ in range(MAX_ACL_RULES + 1)), identity)
    with pytest.raises(InvalidOperationError, match="is invalid"):
        encode_acl_rules((rules[0].model_copy(update={"ingress_rate_limit_bps": 0}),), identity)
    with pytest.raises(InvalidOperationError, match="not normalized"):
        encode_acl_rules((rules[0].model_copy(update={"source_ip": "0.0.0.0"}),), identity)


def test_adapter_replaces_and_verifies_complete_acl_table() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    rule = acl_rules_from_payload(parse_table_payload(acl_fixture_payload()), identity)[0]
    desired = (rule,)
    encoded = encode_acl_rules(desired, identity)
    transport = FakeTransport((fixture_payload(), b"[]", b"", encoded))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.replace_acl_rules(desired, expected_current=())

    assert result.changed
    assert result.value == desired
    assert transport.requests == [
        ("GET", "/sys.b"),
        ("GET", "/acl.b"),
        ("POST", "/acl.b"),
        ("GET", "/acl.b"),
    ]
    assert transport.request_details[2][2] == encoded
    assert transport.request_details[2][3] == {"Content-Type": "text/plain"}


def test_adapter_skips_acl_post_for_no_op_and_validates_port_6_ingress() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    rules = acl_rules_from_payload(parse_table_payload(acl_fixture_payload()), identity)
    desired = (rules[0],)
    encoded = encode_acl_rules(desired, identity)
    transport = FakeTransport((fixture_payload(), encoded))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.replace_acl_rules(desired, expected_current=desired)

    assert not result.changed
    assert transport.requests == [("GET", "/sys.b"), ("GET", "/acl.b")]
    adapter.validate_acl_rules(rules)
    assert transport.requests == [("GET", "/sys.b"), ("GET", "/acl.b")]


def test_adapter_rejects_stale_acl_baseline_before_post() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    desired = (acl_rules_from_payload(parse_table_payload(acl_fixture_payload()), identity)[0],)
    encoded = encode_acl_rules(desired, identity)
    transport = FakeTransport((fixture_payload(), encoded))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match="changed since the expected baseline"):
        adapter.replace_acl_rules(desired, expected_current=())

    assert transport.requests == [("GET", "/sys.b"), ("GET", "/acl.b")]


def test_port_statistics_reject_invalid_counter_arrays() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    data = parse_payload(stats_fixture_payload())
    rx_packets = data["rtp"]
    assert isinstance(rx_packets, list)
    rx_packets[0] = -1

    with pytest.raises(ProtocolError, match="unsigned 32-bit"):
        port_statistics_from_payload(data, identity)


def test_adapter_normalizes_static_and_dynamic_hosts() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport((static_host_fixture_payload(), dynamic_host_fixture_payload()))
    tested_plugin = CSS106Plugin(transport_factory=lambda connection: transport)  # type: ignore[arg-type]
    adapter = tested_plugin.create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=tested_plugin.support_records()[0],
    )

    hosts = adapter.get_hosts()

    assert len(hosts) == 4
    assert hosts[0].entry_type.value == "static"
    assert hosts[0].mac_address == "02:00:00:00:00:01"
    assert hosts[0].port_numbers == (1, 2)
    assert hosts[0].vlan_id == 10
    assert hosts[0].mirror
    assert hosts[1].drop
    assert hosts[2].entry_type.value == "dynamic"
    assert hosts[2].port_numbers == (3,)
    assert hosts[2].vlan_id is None
    assert hosts[3].port_numbers == (6,)
    assert hosts[3].vlan_id == 10
    assert transport.requests == [("GET", "/host.b"), ("GET", "/!dhost.b")]


def test_static_host_encoder_emits_exact_ordered_table_and_validates_rows() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    hosts = static_hosts_from_payload(parse_table_payload(static_host_fixture_payload()), identity)

    assert encode_static_hosts((), identity) == b"[]"
    assert encode_static_hosts(hosts, identity) == static_host_fixture_payload().strip()
    dynamic = HostEntry(
        entry_type="dynamic",
        mac_address="02:00:00:00:00:03",
        port_numbers=(1,),
    )
    with pytest.raises(InvalidOperationError, match="cannot be dynamic"):
        encode_static_hosts((dynamic,), identity)
    port_6_host = hosts[0].model_copy(update={"port_numbers": (6,)})
    port_6_rows = parse_table_payload(encode_static_hosts((port_6_host,), identity))
    assert isinstance(port_6_rows[0], dict)
    assert port_6_rows[0]["prt"] == 0x20
    with pytest.raises(InvalidOperationError, match=f"cannot exceed {MAX_STATIC_HOSTS}"):
        encode_static_hosts(tuple(hosts[0] for _ in range(MAX_STATIC_HOSTS + 1)), identity)
    with pytest.raises(InvalidOperationError, match="is invalid"):
        encode_static_hosts((hosts[0].model_copy(update={"vlan_id": 4096}),), identity)
    with pytest.raises(ProtocolError, match=f"exceeds {MAX_STATIC_HOSTS}"):
        static_hosts_from_payload([{}] * (MAX_STATIC_HOSTS + 1), identity)


def test_adapter_replaces_and_verifies_complete_static_host_table() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    desired = static_hosts_from_payload(
        parse_table_payload(static_host_fixture_payload()), identity
    )
    encoded = encode_static_hosts(desired, identity)
    transport = FakeTransport((fixture_payload(), b"[]", b"", encoded))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.replace_static_hosts(desired, expected_current=())

    assert result.changed
    assert result.value == desired
    assert transport.requests == [
        ("GET", "/sys.b"),
        ("GET", "/host.b"),
        ("POST", "/host.b"),
        ("GET", "/host.b"),
    ]
    assert transport.request_details[2][2] == static_host_fixture_payload().strip()


def test_adapter_static_host_no_op_and_read_back_mismatch() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    desired = static_hosts_from_payload(
        parse_table_payload(static_host_fixture_payload()), identity
    )
    transport = FakeTransport((fixture_payload(), static_host_fixture_payload()))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.replace_static_hosts(desired, expected_current=desired)

    assert not result.changed
    assert transport.requests == [("GET", "/sys.b"), ("GET", "/host.b")]

    mismatch_transport = FakeTransport((fixture_payload(), b"[]", b"", b"[]"))
    mismatch_adapter = CSS106Plugin(
        transport_factory=lambda connection: mismatch_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(ProtocolError, match="full-table read-back"):
        mismatch_adapter.replace_static_hosts(desired, expected_current=())


def test_adapter_rejects_stale_static_host_baseline_before_post() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    current = static_hosts_from_payload(
        parse_table_payload(static_host_fixture_payload()), identity
    )
    transport = FakeTransport((fixture_payload(), static_host_fixture_payload()))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match="changed since the expected baseline"):
        adapter.replace_static_hosts(current, expected_current=())

    assert transport.requests == [("GET", "/sys.b"), ("GET", "/host.b")]


def test_host_decoders_reject_invalid_rows() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None

    static_rows = parse_table_payload(static_host_fixture_payload())
    assert isinstance(static_rows[0], dict)
    static_rows[0]["prt"] = 0x40
    with pytest.raises(ProtocolError, match="6-port bitmask"):
        static_hosts_from_payload(static_rows, identity)

    with pytest.raises(ProtocolError, match="static host row 0 must be an object"):
        static_hosts_from_payload([1], identity)

    duplicate_rows = parse_table_payload(static_host_fixture_payload())
    duplicate_rows.append(duplicate_rows[0])
    with pytest.raises(ProtocolError, match="contains duplicate"):
        static_hosts_from_payload(duplicate_rows, identity)

    invalid_action = parse_table_payload(static_host_fixture_payload())
    assert isinstance(invalid_action[0], dict)
    invalid_action[0]["drp"] = 2
    with pytest.raises(ProtocolError, match="must be 0 or 1"):
        static_hosts_from_payload(invalid_action, identity)

    dynamic_rows = parse_table_payload(dynamic_host_fixture_payload())
    assert isinstance(dynamic_rows[0], dict)
    dynamic_rows[0]["adr"] = "000000000000"
    with pytest.raises(ProtocolError, match="zero MAC"):
        dynamic_hosts_from_payload(dynamic_rows, identity)

    with pytest.raises(ProtocolError, match="dynamic host row 0 must be an object"):
        dynamic_hosts_from_payload([1], identity)

    invalid_port = parse_table_payload(dynamic_host_fixture_payload())
    assert isinstance(invalid_port[0], dict)
    invalid_port[0]["prt"] = 6
    with pytest.raises(ProtocolError, match="between 0 and 5"):
        dynamic_hosts_from_payload(invalid_port, identity)


def test_adapter_normalizes_rstp_state() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport((rstp_system_fixture_payload(), rstp_fixture_payload()))
    tested_plugin = CSS106Plugin(transport_factory=lambda connection: transport)  # type: ignore[arg-type]
    adapter = tested_plugin.create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=tested_plugin.support_records()[0],
    )

    info = adapter.get_rstp()

    assert info.bridge_priority == 0x8000
    assert info.cost_mode.value == "short"
    assert not info.forward_reserved_multicast
    assert info.root_bridge_priority == 0x8000
    assert info.root_bridge_mac == "02:00:00:00:00:01"
    assert len(info.ports) == 6
    assert info.ports[0].protocol.value == "rstp"
    assert info.ports[0].role.value == "designated"
    assert info.ports[0].configured_path_cost == 4
    assert info.ports[0].point_to_point
    assert info.ports[0].edge
    assert info.ports[0].port_type.value == "edge"
    assert info.ports[0].state.value == "forwarding"
    assert info.ports[4].port_type.value == "point_to_point"
    assert info.ports[4].state.value == "discarding"
    assert transport.requests == [("GET", "/sys.b"), ("GET", "/rstp.b")]


def test_rstp_encoders_emit_complete_groups_and_manage_port_6() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None

    content, desired = encode_rstp_port_enable_update(
        parse_payload(rstp_fixture_payload()),
        identity,
        RstpPortEnableUpdate(number=6, enabled=False),
    )
    assert content == b"{ena:0x1f}"
    assert not desired.enabled_mask & 0x20

    bridge_content, bridge_desired = encode_rstp_bridge_update(
        parse_payload(rstp_system_fixture_payload()),
        RstpBridgeUpdate(
            bridge_priority=0x9000,
            cost_mode="long",
            forward_reserved_multicast=True,
        ),
    )
    assert bridge_content == b"{prio:0x9000,cost:0x01,frmc:0x01}"
    assert bridge_desired.bridge_priority == 0x9000


def test_adapter_rejects_rstp_changes_disabled_by_fresh_reserved_multicast_state() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    system = rstp_system_fixture_payload().replace(b"frmc:0x00", b"frmc:0x01")
    current = rstp_from_payloads(
        parse_payload(rstp_fixture_payload()), parse_payload(system), identity
    )
    transport = FakeTransport((system, rstp_fixture_payload()))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match="reserved multicast forwarding"):
        adapter.set_rstp_port_enabled(
            RstpPortEnableUpdate(number=5, enabled=False), expected_current=current
        )

    assert transport.requests == [("GET", "/sys.b"), ("GET", "/rstp.b")]


def test_adapter_rejects_rstp_bridge_change_using_fresh_reserved_multicast_state() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    system = rstp_system_fixture_payload().replace(b"frmc:0x00", b"frmc:0x01")
    current = rstp_from_payloads(
        parse_payload(rstp_fixture_payload()), parse_payload(system), identity
    )
    transport = FakeTransport((system, rstp_fixture_payload()))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match="reserved multicast forwarding"):
        adapter.set_rstp_bridge(RstpBridgeUpdate(cost_mode="long"), expected_current=current)

    assert transport.requests == [("GET", "/sys.b"), ("GET", "/rstp.b")]


def test_adapter_sets_rstp_enable_with_baseline_noop_and_readback_guards() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    before = rstp_from_payloads(
        parse_payload(rstp_fixture_payload()),
        parse_payload(rstp_system_fixture_payload()),
        identity,
    )
    changed_payload = rstp_fixture_payload().replace(b"ena:0x3f", b"ena:0x2f")
    transport = FakeTransport(
        (
            rstp_system_fixture_payload(),
            rstp_fixture_payload(),
            b"",
            rstp_system_fixture_payload(),
            changed_payload,
        )
    )
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_rstp_port_enabled(
        RstpPortEnableUpdate(number=5, enabled=False), expected_current=before
    )

    assert result.changed
    assert not result.value.ports[4].enabled
    assert result.value.ports[5].enabled
    assert transport.requests == [
        ("GET", "/sys.b"),
        ("GET", "/rstp.b"),
        ("POST", "/rstp.b"),
        ("GET", "/sys.b"),
        ("GET", "/rstp.b"),
    ]
    assert transport.request_details[2][2] == b"{ena:0x2f}"

    no_op_transport = FakeTransport((rstp_system_fixture_payload(), rstp_fixture_payload()))
    no_op_adapter = CSS106Plugin(
        transport_factory=lambda connection: no_op_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    no_op = no_op_adapter.set_rstp_port_enabled(
        RstpPortEnableUpdate(number=5, enabled=True), expected_current=before
    )
    assert not no_op.changed
    assert no_op_transport.requests == [("GET", "/sys.b"), ("GET", "/rstp.b")]

    stale_transport = FakeTransport((rstp_system_fixture_payload(), rstp_fixture_payload()))
    stale_adapter = CSS106Plugin(
        transport_factory=lambda connection: stale_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    stale = before.model_copy(
        update={
            "ports": (
                *before.ports[:4],
                before.ports[4].model_copy(update={"enabled": False}),
                before.ports[5],
            )
        }
    )
    with pytest.raises(InvalidOperationError, match="changed since the expected baseline"):
        stale_adapter.set_rstp_port_enabled(
            RstpPortEnableUpdate(number=5, enabled=False), expected_current=stale
        )
    assert stale_transport.requests == [("GET", "/sys.b"), ("GET", "/rstp.b")]

    mismatch_transport = FakeTransport(
        (
            rstp_system_fixture_payload(),
            rstp_fixture_payload(),
            b"",
            rstp_system_fixture_payload(),
            rstp_fixture_payload(),
        )
    )
    mismatch_adapter = CSS106Plugin(
        transport_factory=lambda connection: mismatch_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(ProtocolError, match="read-back verification"):
        mismatch_adapter.set_rstp_port_enabled(
            RstpPortEnableUpdate(number=5, enabled=False), expected_current=before
        )


def test_rstp_precondition_distinguishes_wire_flags_with_same_normalized_type() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    expected = rstp_from_payloads(
        parse_payload(rstp_fixture_payload()),
        parse_payload(rstp_system_fixture_payload()),
        identity,
    )
    concurrent_payload = rstp_fixture_payload().replace(b"p2p:0x3f", b"p2p:0x3e")
    concurrent = rstp_from_payloads(
        parse_payload(concurrent_payload),
        parse_payload(rstp_system_fixture_payload()),
        identity,
    )
    assert expected.ports[0].port_type == concurrent.ports[0].port_type
    assert expected.ports[0].point_to_point
    assert not concurrent.ports[0].point_to_point
    assert expected.ports[0].edge and concurrent.ports[0].edge
    transport = FakeTransport((rstp_system_fixture_payload(), concurrent_payload))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match="changed since the expected baseline"):
        adapter.set_rstp_port_enabled(
            RstpPortEnableUpdate(number=5, enabled=False), expected_current=expected
        )

    assert transport.requests == [("GET", "/sys.b"), ("GET", "/rstp.b")]


def test_adapter_bridge_write_is_complete_verified_and_advertised() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    before = rstp_from_payloads(
        parse_payload(rstp_fixture_payload()),
        parse_payload(rstp_system_fixture_payload()),
        identity,
    )
    changed_system = rstp_system_fixture_payload().replace(b"prio:0x8000", b"prio:0x9000")
    transport = FakeTransport(
        (
            rstp_system_fixture_payload(),
            rstp_fixture_payload(),
            b"",
            changed_system,
            rstp_fixture_payload(),
        )
    )
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_rstp_bridge(
        RstpBridgeUpdate(bridge_priority=0x9000), expected_current=before
    )

    assert result.changed
    assert result.value.bridge_priority == 0x9000
    assert transport.request_details[2][2] == b"{prio:0x9000,cost:0x00,frmc:0x00}"
    assert adapter.capabilities.supports("rstp_bridge_write")


def test_rstp_decoder_handles_all_combined_states_and_rejects_roles() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    rstp_data = parse_payload(rstp_fixture_payload())
    rstp_data["rstp"] = 0x3E
    rstp_data["ena"] = 0x2A
    rstp_data["p2p"] = 0x0A
    rstp_data["edge"] = 0x0C
    rstp_data["lrn"] = 0x0A
    rstp_data["fwd"] = 0x0C
    rstp_data["role"] = [0, 1, 2, 3, 4, 0]
    rstp_data["rpc"] = [0, 1, 2, 3, 4, 5]

    info = rstp_from_payloads(rstp_data, parse_payload(rstp_system_fixture_payload()), identity)

    assert info.ports[0].protocol.value == "stp"
    assert not info.ports[0].enabled
    assert info.ports[0].port_type.value == "shared"
    assert info.ports[0].state.value == "discarding"
    assert info.ports[1].port_type.value == "point_to_point"
    assert info.ports[1].point_to_point
    assert not info.ports[1].edge
    assert info.ports[1].state.value == "learning"
    assert info.ports[1].enabled
    assert info.ports[2].port_type.value == "edge"
    assert not info.ports[2].point_to_point
    assert info.ports[2].edge
    assert info.ports[2].state.value == "forwarding"
    assert info.ports[3].port_type.value == "edge"
    assert info.ports[3].point_to_point
    assert info.ports[3].edge
    assert info.ports[3].state.value == "forwarding"
    assert info.ports[5].root_path_cost == 5
    assert info.ports[5].configured_path_cost == 4
    assert [port.role.value for port in info.ports[:5]] == [
        "disabled",
        "alternate",
        "root",
        "designated",
        "backup",
    ]

    rstp_data["role"] = [5, 0, 0, 0, 0, 0]
    with pytest.raises(ProtocolError, match="unknown value 5"):
        rstp_from_payloads(rstp_data, parse_payload(rstp_system_fixture_payload()), identity)

    system_data = parse_payload(rstp_system_fixture_payload())
    system_data["cost"] = 2
    with pytest.raises(ProtocolError, match="between 0 and 1"):
        rstp_from_payloads(parse_payload(rstp_fixture_payload()), system_data, identity)


def test_rstp_adapter_revalidates_identity_before_reading_state() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    changed_system = rstp_system_fixture_payload().replace(b"322e3139", b"322e3230")
    transport = FakeTransport(changed_system)
    tested_plugin = CSS106Plugin(transport_factory=lambda connection: transport)  # type: ignore[arg-type]
    adapter = tested_plugin.create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=tested_plugin.support_records()[0],
    )

    with pytest.raises(ProtocolError, match="identity changed"):
        adapter.get_rstp()
    assert transport.requests == [("GET", "/sys.b")]


def test_adapter_normalizes_snmp_configuration() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(snmp_fixture_payload())
    tested_plugin = CSS106Plugin(transport_factory=lambda connection: transport)  # type: ignore[arg-type]
    adapter = tested_plugin.create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=tested_plugin.support_records()[0],
    )

    info = adapter.get_snmp()

    assert info.enabled
    assert info.community == "public"
    assert info.contact == "Ops"
    assert info.location == "Office"
    assert transport.requests == [("GET", "/snmp.b")]


def test_snmp_decoder_rejects_invalid_values() -> None:
    data = parse_payload(snmp_fixture_payload())
    data["en"] = 2
    with pytest.raises(ProtocolError, match="must be 0 or 1"):
        snmp_from_payload(data)

    data = parse_payload(snmp_fixture_payload())
    data["com"] = "61" * 65
    with pytest.raises(ProtocolError, match="invalid values"):
        snmp_from_payload(data)


def test_snmp_metadata_encoder_preserves_raw_service_fields_and_exact_order() -> None:
    data = parse_payload(snmp_fixture_payload())
    data["com"] = "5055424c4943"

    content, desired = encode_snmp_metadata_update(
        data,
        SnmpMetadataUpdate(contact="Network Ops"),
    )

    assert content == (
        b"{en:0x01,com:'5055424c4943',ci:'4e6574776f726b204f7073',loc:'4f6666696365'}"
    )
    assert desired.enabled == 1
    assert desired.raw_community == "5055424c4943"
    assert desired.raw_location == "4f6666696365"


def test_snmp_metadata_encoder_preserves_omitted_and_clears_empty_values() -> None:
    content, desired = encode_snmp_metadata_update(
        parse_payload(snmp_fixture_payload()),
        SnmpMetadataUpdate(contact=None, location=""),
    )

    assert content == b"{en:0x01,com:'7075626c6963',ci:'4f7073',loc:''}"
    assert desired.raw_contact == "4f7073"
    assert desired.raw_location == ""


@pytest.mark.parametrize(
    "update, message",
    [
        (SnmpMetadataUpdate(contact="x" * (MAX_SNMP_TEXT_UNITS + 1)), "cannot exceed"),
        (SnmpMetadataUpdate(location="Rack\n1"), "printable Unicode"),
        (SnmpMetadataUpdate(contact="😀" * 33), "UTF-16 code units"),
    ],
)
def test_snmp_metadata_encoder_rejects_unvalidated_values(
    update: SnmpMetadataUpdate, message: str
) -> None:
    with pytest.raises(InvalidOperationError, match=message):
        encode_snmp_metadata_update(parse_payload(snmp_fixture_payload()), update)


def test_complete_snmp_encoder_updates_service_and_secret_community_exactly() -> None:
    content, desired = encode_snmp_configuration_update(
        parse_payload(snmp_fixture_payload()),
        SnmpConfigurationUpdate(
            enabled=False,
            community=SecretStr("private"),
            contact="Tëam",
        ),
    )

    assert content == (b"{en:0x00,com:'70726976617465',ci:'54c3ab616d',loc:'4f6666696365'}")
    assert desired.enabled == 0
    assert desired.raw_community == "70726976617465"


def test_adapter_sets_and_verifies_complete_snmp_configuration() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    after = b"{en:0x00,com:'70726976617465',ci:'4f7073',loc:'4f6666696365'}"
    transport = FakeTransport((fixture_payload(), snmp_fixture_payload(), b"", after))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_snmp_configuration(
        SnmpConfigurationUpdate(enabled=False, community=SecretStr("private"))
    )

    assert result.changed
    assert result.value.enabled is False
    assert result.value.community == "private"
    assert transport.request_details[2][2] == after
    assert "private" not in repr(SnmpConfigurationUpdate(community=SecretStr("private")))


def test_adapter_sets_and_verifies_complete_snmp_metadata_state() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    after = updated_snmp_payload(contact="Network Ops", location="Rack 1")
    transport = FakeTransport((fixture_payload(), snmp_fixture_payload(), b"", after))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_snmp_metadata(SnmpMetadataUpdate(contact="Network Ops", location="Rack 1"))

    assert result.changed
    assert result.value.contact == "Network Ops"
    assert result.value.location == "Rack 1"
    assert result.value.community == "public"
    assert set(result.model_dump(mode="json")) == {"changed", "value", "warnings"}
    assert transport.requests == [
        ("GET", "/sys.b"),
        ("GET", "/snmp.b"),
        ("POST", "/snmp.b"),
        ("GET", "/snmp.b"),
    ]
    assert transport.request_details[2][2:] == (
        b"{en:0x01,com:'7075626c6963',ci:'4e6574776f726b204f7073',loc:'5261636b2031'}",
        {"Content-Type": "text/plain"},
    )


def test_adapter_skips_snmp_metadata_post_for_omitted_or_matching_values() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport((fixture_payload(), snmp_fixture_payload()))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_snmp_metadata(SnmpMetadataUpdate(contact="Ops"))

    assert not result.changed
    assert result.value.location == "Office"
    assert transport.requests == [("GET", "/sys.b"), ("GET", "/snmp.b")]


def test_adapter_rejects_snmp_identity_change_and_full_state_mismatch() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    changed_identity = fixture_payload().replace(b"322e3139", b"322e3230")
    transport = FakeTransport(changed_identity)
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(ProtocolError, match="identity changed"):
        adapter.set_snmp_metadata(SnmpMetadataUpdate(contact="NOC"))
    assert transport.requests == [("GET", "/sys.b")]

    changed_community = updated_snmp_payload(contact="NOC").replace(
        b"7075626c6963", b"70726976617465"
    )
    transport = FakeTransport((fixture_payload(), snmp_fixture_payload(), b"", changed_community))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(ProtocolError, match="read-back verification"):
        adapter.set_snmp_metadata(SnmpMetadataUpdate(contact="NOC"))


def test_adapter_validates_all_snmp_metadata_before_transport() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(fixture_payload())
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    with pytest.raises(InvalidOperationError, match="printable Unicode"):
        adapter.set_snmp_metadata(SnmpMetadataUpdate(contact="Ops", location="Rack\n1"))
    assert transport.requests == []


def test_adapter_dry_run_validation_uses_normalized_state_without_transport() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(b"")
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    ports = ports_from_link_payload(parse_payload(link_fixture_payload()), identity)
    rstp = rstp_from_payloads(
        parse_payload(rstp_fixture_payload()),
        parse_payload(rstp_system_fixture_payload()),
        identity,
    )
    forwarding = forwarding_from_payload(parse_payload(forwarding_fixture_payload()), identity)
    port_vlans = port_vlans_from_forwarding_payload(
        parse_payload(forwarding_fixture_payload()), identity
    )
    hosts = static_hosts_from_payload(parse_table_payload(static_host_fixture_payload()), identity)
    rules = acl_rules_from_payload(parse_table_payload(acl_fixture_payload()), identity)
    vlans = vlans_from_payload(parse_table_payload(vlan_fixture_payload()), identity)

    adapter.validate_device_name(DeviceNameUpdate(name="Core Switch"))
    adapter.validate_port_name(PortNameUpdate(number=6, name="Uplink"))
    adapter.validate_port_configuration(
        PortConfigurationUpdate(number=6, flow_control=False), current=ports[5]
    )
    adapter.validate_snmp_metadata(SnmpMetadataUpdate(contact="Ops", location="Rack 1"))
    adapter.validate_rstp_port_enabled(RstpPortEnableUpdate(number=6, enabled=False), current=rstp)
    adapter.validate_forwarding_port_policy(
        ForwardingPortPolicyUpdate(number=6, lock=True), current=forwarding
    )
    adapter.validate_forwarding_matrix(
        ForwardingMatrixUpdate(number=6, destination_port_numbers=(1, 2, 3, 4, 5)),
        current=forwarding,
    )
    adapter.validate_forwarding_mirroring(
        ForwardingMirroringUpdate(source_port_number=6, mirror_target_port=6),
        current=forwarding,
    )
    adapter.validate_static_hosts(hosts)
    adapter.validate_acl_rules(rules)
    adapter.validate_port_vlan_policy(
        PortVlanPolicyUpdate(number=6, force_vlan_id=False), current=port_vlans
    )
    adapter.validate_vlans(vlans, current=vlans)

    assert transport.requests == []


def test_adapter_dry_run_rejects_static_host_overflow() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(b"")
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    host = static_hosts_from_payload(parse_table_payload(static_host_fixture_payload()), identity)[
        0
    ]

    with pytest.raises(InvalidOperationError, match=f"cannot exceed {MAX_STATIC_HOSTS}"):
        adapter.validate_static_hosts(tuple(host for _ in range(MAX_STATIC_HOSTS + 1)))

    assert transport.requests == []


def test_adapter_normalizes_port_vlan_policy() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(forwarding_fixture_payload())
    tested_plugin = CSS106Plugin(transport_factory=lambda connection: transport)  # type: ignore[arg-type]
    adapter = tested_plugin.create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=tested_plugin.support_records()[0],
    )

    ports = adapter.get_port_vlans()

    assert len(ports) == 6
    assert ports[0].mode.value == "optional"
    assert ports[0].receive.value == "any"
    assert ports[0].default_vlan_id == 1
    assert not ports[0].force_vlan_id
    assert ports[0].egress.value == "preserve"
    assert transport.requests == [("GET", "/fwd.b")]


def test_port_vlan_parser_handles_all_supported_modes() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    data = parse_payload(forwarding_fixture_payload())
    data["vlan"] = [0, 1, 2, 3, 0, 1]
    data["vlni"] = [0, 1, 2, 0, 1, 2]
    data["vlnh"] = [0, 1, 2, 0, 1, 2]
    data["fvid"] = 0x25

    ports = port_vlans_from_forwarding_payload(data, identity)

    assert [port.mode.value for port in ports] == [
        "disabled",
        "optional",
        "enabled",
        "strict",
        "disabled",
        "optional",
    ]
    assert [port.receive.value for port in ports] == [
        "any",
        "tagged_only",
        "untagged_only",
        "any",
        "tagged_only",
        "untagged_only",
    ]
    assert [port.egress.value for port in ports] == [
        "preserve",
        "strip",
        "add_if_missing",
        "preserve",
        "strip",
        "add_if_missing",
    ]
    assert [port.force_vlan_id for port in ports] == [True, False, True, False, False, True]


def test_port_vlan_encoder_posts_complete_group_for_port_6() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    before_data = parse_payload(forwarding_fixture_payload())
    before_state = port_vlan_write_state_from_payload(before_data, identity)

    content, desired = encode_port_vlan_policy_update(
        before_data,
        identity,
        PortVlanPolicyUpdate(
            number=6,
            mode="strict",
            receive="untagged_only",
            default_vlan_id=4094,
            force_vlan_id=True,
            egress="strip",
        ),
    )

    assert content == (
        b"{vlan:[0x01,0x01,0x01,0x01,0x01,0x03],"
        b"vlni:[0x00,0x00,0x00,0x00,0x00,0x02],"
        b"dvid:[0x0001,0x0001,0x0001,0x0001,0x0001,0x0ffe],"
        b"fvid:0x20,vlnh:[0x00,0x00,0x00,0x00,0x00,0x01]}"
    )
    assert desired.modes[5] == 3
    assert desired.receive_modes[5] == 2
    assert desired.default_vlan_ids[5] == 4094
    assert desired.egress_modes[5] == 1
    assert desired.force_vlan_id_mask == 0x20
    assert desired.modes[:5] == before_state.modes[:5]


def test_port_vlan_encoder_rejects_nonexistent_port_even_for_constructed_model() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None

    with pytest.raises(InvalidOperationError, match="does not exist"):
        encode_port_vlan_policy_update(
            parse_payload(forwarding_fixture_payload()),
            identity,
            PortVlanPolicyUpdate.model_construct(number=7, force_vlan_id=True),
        )


def test_adapter_sets_port_vlan_policy_with_stale_noop_and_readback_guards() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    before_data = parse_payload(forwarding_fixture_payload())
    before = port_vlans_from_forwarding_payload(before_data, identity)
    changed_payload = forwarding_fixture_payload().replace(
        b"vlnh:[0x00,0x00,0x00,0x00,0x00,0x00]",
        b"vlnh:[0x00,0x00,0x00,0x00,0x01,0x00]",
    )
    transport = FakeTransport(
        (fixture_payload(), forwarding_fixture_payload(), b"", changed_payload)
    )
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.set_port_vlan_policy(
        PortVlanPolicyUpdate(number=5, egress="strip"), expected_current=before
    )

    assert result.changed
    assert result.value[4].egress.value == "strip"
    assert result.value[5] == before[5]
    assert transport.requests == [
        ("GET", "/sys.b"),
        ("GET", "/fwd.b"),
        ("POST", "/fwd.b"),
        ("GET", "/fwd.b"),
    ]
    assert transport.request_details[2][2] == (
        b"{vlan:[0x01,0x01,0x01,0x01,0x01,0x01],"
        b"vlni:[0x00,0x00,0x00,0x00,0x00,0x00],"
        b"dvid:[0x0001,0x0001,0x0001,0x0001,0x0001,0x0001],"
        b"fvid:0x00,vlnh:[0x00,0x00,0x00,0x00,0x01,0x00]}"
    )

    no_op_transport = FakeTransport((fixture_payload(), forwarding_fixture_payload()))
    no_op_adapter = CSS106Plugin(
        transport_factory=lambda connection: no_op_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    no_op = no_op_adapter.set_port_vlan_policy(
        PortVlanPolicyUpdate(number=5, egress="preserve"), expected_current=before
    )
    assert not no_op.changed
    assert no_op_transport.requests == [("GET", "/sys.b"), ("GET", "/fwd.b")]

    stale_transport = FakeTransport((fixture_payload(), forwarding_fixture_payload()))
    stale_adapter = CSS106Plugin(
        transport_factory=lambda connection: stale_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    stale = list(before)
    stale[0] = stale[0].model_copy(update={"default_vlan_id": 2})
    with pytest.raises(InvalidOperationError, match="changed since the expected baseline"):
        stale_adapter.set_port_vlan_policy(
            PortVlanPolicyUpdate(number=5, egress="strip"),
            expected_current=tuple(stale),
        )
    assert stale_transport.requests == [("GET", "/sys.b"), ("GET", "/fwd.b")]

    mismatch_transport = FakeTransport(
        (fixture_payload(), forwarding_fixture_payload(), b"", forwarding_fixture_payload())
    )
    mismatch_adapter = CSS106Plugin(
        transport_factory=lambda connection: mismatch_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(ProtocolError, match="complete-group read-back"):
        mismatch_adapter.set_port_vlan_policy(
            PortVlanPolicyUpdate(number=5, egress="strip"), expected_current=before
        )


def test_adapter_normalizes_vlan_table() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    transport = FakeTransport(vlan_fixture_payload())
    tested_plugin = CSS106Plugin(transport_factory=lambda connection: transport)  # type: ignore[arg-type]
    adapter = tested_plugin.create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=tested_plugin.support_records()[0],
    )

    vlans = adapter.get_vlans()

    assert [vlan.vlan_id for vlan in vlans] == [10, 20]
    assert vlans[0].igmp_snooping
    assert vlans[0].ports[0].mode.value == "strip"
    assert vlans[0].ports[5].mode.value == "add_if_missing"
    assert vlans[1].independent_learning
    assert {port.mode.value for port in vlans[1].ports} == {
        "preserve",
        "strip",
        "add_if_missing",
        "not_member",
    }
    assert transport.requests == [("GET", "/vlan.b")]


def test_vlan_write_state_preserves_wire_order_while_public_read_stays_sorted() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    rows = parse_table_payload(vlan_fixture_payload())

    state = vlan_table_write_state_from_payload(rows, identity)
    public = vlans_from_payload(rows, identity)

    assert [row.vlan_id for row in state.rows] == [20, 10]
    assert [vlan.vlan_id for vlan in public] == [10, 20]
    assert [vlan.table_position for vlan in public] == [1, 0]
    assert all("table_position" not in vlan.model_dump(mode="json") for vlan in public)


def test_vlan_decoders_reject_invalid_values() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None

    forwarding = parse_payload(forwarding_fixture_payload())
    forwarding["vlan"] = [0, 1, 2, 3, 4, 0]
    with pytest.raises(ProtocolError, match="unknown value 4"):
        port_vlans_from_forwarding_payload(forwarding, identity)

    rows = parse_table_payload(vlan_fixture_payload())
    assert isinstance(rows[0], dict)
    rows.append(rows[0].copy())
    with pytest.raises(ProtocolError, match="duplicate VLAN ID"):
        vlans_from_payload(rows, identity)

    with pytest.raises(ProtocolError, match=f"exceeds {MAX_VLAN_ENTRIES}"):
        vlans_from_payload([{}] * (MAX_VLAN_ENTRIES + 1), identity)


def test_vlan_table_encoder_posts_complete_rows_and_manages_port_6() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    before = vlans_from_payload(parse_table_payload(vlan_fixture_payload()), identity)
    desired = (
        before[0].model_copy(
            update={
                "independent_learning": True,
                "ports": (
                    before[0].ports[0].model_copy(update={"mode": VlanMembershipMode.PRESERVE}),
                    *before[0].ports[1:5],
                    before[0].ports[5].model_copy(update={"mode": VlanMembershipMode.NOT_MEMBER}),
                ),
            }
        ),
        before[1],
    )

    content = encode_vlans(desired, before, identity)

    assert content == (
        b"[{vid:0x0014,ivl:0x01,igmp:0x00,"
        b"prt:[0x00,0x03,0x01,0x01,0x03,0x02]},"
        b"{vid:0x000a,ivl:0x01,igmp:0x01,"
        b"prt:[0x00,0x01,0x03,0x03,0x03,0x03]}]"
    )

    added = VlanInfo(
        vlan_id=30,
        independent_learning=False,
        igmp_snooping=False,
        ports=tuple(
            VlanPortMembership(
                port_number=number,
                mode="strip" if number == 6 else "not_member",
            )
            for number in range(1, 7)
        ),
    )
    added_content = encode_vlans((*desired, added), before, identity)
    added_rows = parse_table_payload(added_content)
    assert isinstance(added_rows[2], dict)
    assert added_rows[2]["prt"][-1] == 1

    removed_content = encode_vlans((before[1],), before, identity)
    assert len(parse_table_payload(removed_content)) == 1

    appended = added.model_copy(
        update={
            "ports": tuple(
                port.model_copy(update={"mode": VlanMembershipMode.NOT_MEMBER})
                if port.port_number == 6
                else port
                for port in added.ports
            )
        }
    )
    appended_content = encode_vlans((*desired, appended), before, identity)
    assert appended_content.index(b"vid:0x0014") < appended_content.index(b"vid:0x000a")
    assert appended_content.index(b"vid:0x000a") < appended_content.index(b"vid:0x001e")

    duplicate_position = (
        desired[0].model_copy(update={"table_position": 0}),
        desired[1].model_copy(update={"table_position": 0}),
    )
    with pytest.raises(InvalidOperationError, match="table positions must be unique"):
        encode_vlans(duplicate_position, before, identity)


def test_adapter_replaces_vlan_table_with_identity_stale_noop_and_readback_guards() -> None:
    identity = identity_from_system(parse_payload(fixture_payload()))
    assert identity is not None
    before = vlans_from_payload(parse_table_payload(vlan_fixture_payload()), identity)
    desired = (
        before[0].model_copy(update={"igmp_snooping": False}),
        before[1],
    )
    desired_payload = encode_vlans(desired, before, identity)
    transport = FakeTransport((fixture_payload(), vlan_fixture_payload(), b"", desired_payload))
    adapter = CSS106Plugin(transport_factory=lambda connection: transport).create(  # type: ignore[arg-type]
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )

    result = adapter.replace_vlans(desired, expected_current=before)

    assert result.changed
    assert result.value == desired
    assert transport.requests == [
        ("GET", "/sys.b"),
        ("GET", "/vlan.b"),
        ("POST", "/vlan.b"),
        ("GET", "/vlan.b"),
    ]
    assert transport.request_details[2][2] == desired_payload

    no_op_transport = FakeTransport((fixture_payload(), vlan_fixture_payload()))
    no_op_adapter = CSS106Plugin(
        transport_factory=lambda connection: no_op_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    no_op = no_op_adapter.replace_vlans(before, expected_current=before)
    assert not no_op.changed
    assert no_op_transport.requests == [("GET", "/sys.b"), ("GET", "/vlan.b")]

    stale_transport = FakeTransport((fixture_payload(), vlan_fixture_payload()))
    stale_adapter = CSS106Plugin(
        transport_factory=lambda connection: stale_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    stale = (before[0].model_copy(update={"igmp_snooping": False}), before[1])
    with pytest.raises(InvalidOperationError, match="changed since the expected baseline"):
        stale_adapter.replace_vlans(desired, expected_current=stale)
    assert stale_transport.requests == [("GET", "/sys.b"), ("GET", "/vlan.b")]

    stale_order_transport = FakeTransport((fixture_payload(), vlan_fixture_payload()))
    stale_order_adapter = CSS106Plugin(
        transport_factory=lambda connection: stale_order_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    stale_order = tuple(
        vlan.model_copy(update={"table_position": 1 - (vlan.table_position or 0)})
        for vlan in before
    )
    assert [vlan.model_dump(mode="json") for vlan in stale_order] == [
        vlan.model_dump(mode="json") for vlan in before
    ]
    with pytest.raises(InvalidOperationError, match="changed since the expected baseline"):
        stale_order_adapter.replace_vlans(desired, expected_current=stale_order)
    assert stale_order_transport.requests == [("GET", "/sys.b"), ("GET", "/vlan.b")]

    mismatch_transport = FakeTransport(
        (fixture_payload(), vlan_fixture_payload(), b"", vlan_fixture_payload())
    )
    mismatch_adapter = CSS106Plugin(
        transport_factory=lambda connection: mismatch_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(ProtocolError, match="full-table read-back"):
        mismatch_adapter.replace_vlans(desired, expected_current=before)

    first_row, second_row = desired_payload[1:-1].split(b"},{", maxsplit=1)
    reordered_payload = b"[{" + second_row + b"," + first_row + b"}]"
    reordered_transport = FakeTransport(
        (fixture_payload(), vlan_fixture_payload(), b"", reordered_payload)
    )
    reordered_adapter = CSS106Plugin(
        transport_factory=lambda connection: reordered_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    reordered = vlans_from_payload(parse_table_payload(reordered_payload), identity)
    assert [vlan.model_dump(mode="json") for vlan in reordered] == [
        vlan.model_dump(mode="json") for vlan in desired
    ]
    assert reordered != desired
    with pytest.raises(ProtocolError, match="full-table read-back"):
        reordered_adapter.replace_vlans(desired, expected_current=before)

    changed_identity = fixture_payload().replace(b"322e3139", b"322e3230")
    identity_transport = FakeTransport(changed_identity)
    identity_adapter = CSS106Plugin(
        transport_factory=lambda connection: identity_transport  # type: ignore[arg-type]
    ).create(
        identity=identity,
        connection=DeviceConnection(url="http://192.0.2.1"),
        policy=FirmwareSafetyPolicy(),
        support=plugin.support_records()[0],
    )
    with pytest.raises(ProtocolError, match="identity changed"):
        identity_adapter.replace_vlans(desired, expected_current=before)
    assert identity_transport.requests == [("GET", "/sys.b")]


def test_parser_handles_nested_values_without_eval() -> None:
    parsed = parse_payload(b"{rows:[{value:0x2a,missing:x}],label:'safe'}")

    assert parsed == {"rows": [{"value": 42, "missing": None}], "label": "safe"}


def test_parser_handles_empty_containers_negative_numbers_and_escapes() -> None:
    parsed = parse_payload(b" {empty:{},items:[],decimal:-12,hex:-0x0a,label:'line\\nquoted\\''} ")

    assert parsed == {
        "empty": {},
        "items": [],
        "decimal": -12,
        "hex": -10,
        "label": "line\nquoted'",
    }


def test_table_parser_accepts_array_root_and_rejects_object_root() -> None:
    assert parse_table_payload(b"[]") == []
    with pytest.raises(ProtocolError, match="must contain an array"):
        parse_table_payload(b"{}")


@pytest.mark.parametrize(
    "payload",
    [b"__import__('os').system('false')", b"{value:0x}", b"{value:'unterminated}"],
)
def test_parser_rejects_invalid_or_executable_text(payload: bytes) -> None:
    with pytest.raises(ProtocolError):
        parse_payload(payload)


def test_parser_rejects_non_ascii_and_non_object_payloads() -> None:
    with pytest.raises(ProtocolError, match="not ASCII"):
        parse_payload(b"\xff")
    with pytest.raises(ProtocolError, match="must contain an object"):
        parse_payload(b"[]")


def test_parser_enforces_resource_limits() -> None:
    with pytest.raises(ProtocolError, match="1 MiB"):
        parse_payload(b" " * (MAX_PAYLOAD_BYTES + 1))

    nested = b"[" * (MAX_NESTING_DEPTH + 1) + b"]" * (MAX_NESTING_DEPTH + 1)
    with pytest.raises(ProtocolError, match="nesting"):
        parse_payload(nested)

    with pytest.raises(ProtocolError, match="number"):
        parse_payload(b"{value:123456789012345678901234567890123}")


def test_system_fields_reject_control_characters_and_invalid_values() -> None:
    data = parse_payload(fixture_payload())
    identity = identity_from_system(data)
    assert identity is not None

    data["id"] = "1b5b33316d"
    with pytest.raises(ProtocolError, match="control characters"):
        system_info_from_payload(data, identity)


def test_system_uptime_uses_100_ticks_per_second() -> None:
    data = parse_payload(fixture_payload())
    identity = identity_from_system(data)
    assert identity is not None

    data["upt"] = 123456

    assert system_info_from_payload(data, identity).uptime_seconds == 1234

    data["id"] = "4f6666696365"
    data["upt"] = -1
    with pytest.raises(ProtocolError, match="invalid values"):
        system_info_from_payload(data, identity)


def test_identity_fields_are_validated() -> None:
    data = parse_payload(fixture_payload())

    data["bld"] = -1
    with pytest.raises(ProtocolError, match="unsigned 32-bit"):
        identity_from_system(data)

    data["bld"] = 1
    data["ver"] = ""
    with pytest.raises(ProtocolError, match="identity contains invalid values"):
        identity_from_system(data)

    data["brd"] = "not-hex"
    with pytest.raises(ProtocolError, match="hex-encoded UI text"):
        identity_from_system(data)


def test_system_network_fields_are_validated() -> None:
    data = parse_payload(fixture_payload())
    identity = identity_from_system(data)
    assert identity is not None

    data["ip"] = 0
    data["sip"] = 0
    data["mac"] = "000000000000"
    info = system_info_from_payload(data, identity)
    assert info.current_ip is None
    assert info.static_ip is None
    assert info.mac_address is None

    data["ip"] = 0x100000000
    with pytest.raises(ProtocolError, match="IPv4"):
        system_info_from_payload(data, identity)

    data["ip"] = 1
    data["mac"] = "invalid"
    with pytest.raises(ProtocolError, match="MAC address"):
        system_info_from_payload(data, identity)

    data["mac"] = "020000000001"
    data["sid"] = 1
    with pytest.raises(ProtocolError, match="must be a string"):
        system_info_from_payload(data, identity)


def test_unknown_product_is_not_claimed() -> None:
    data = parse_payload(fixture_payload())
    data["brd"] = "554e4b4e4f574e"

    assert identity_from_system(data) is None


@pytest.mark.parametrize("fixture", [FIXTURE, SYSTEM_220_FIXTURE], ids=["2.19", "2.20"])
def test_untested_css106_product_is_detected_but_rejected(fixture: Path) -> None:
    payload = fixture.read_bytes().replace(
        b"4353533130362d35472d3153",
        b"4353533130362d31472d34502d3153",
    )
    tested_plugin = CSS106Plugin(transport_factory=lambda connection: FakeTransport(payload))  # type: ignore[arg-type]
    connection = DeviceConnection(url="http://192.0.2.1")
    identity = tested_plugin.probe(connection)

    assert identity is not None
    assert identity.marketing_name == "RB260GSP"
    with pytest.raises(UnsupportedFirmwareError):
        PluginRegistry([tested_plugin]).connect(identity, connection, FirmwareSafetyPolicy())


def test_adapter_rejects_identity_change_after_probe() -> None:
    first = fixture_payload()
    second = SYSTEM_220_FIXTURE.read_bytes()
    responses = iter((first, second))
    tested_plugin = CSS106Plugin(
        transport_factory=lambda connection: FakeTransport(next(responses))  # type: ignore[arg-type]
    )
    connection = DeviceConnection(url="http://192.0.2.1")
    identity = tested_plugin.probe(connection)
    assert identity is not None
    adapter = tested_plugin.create(
        identity=identity,
        connection=connection,
        policy=FirmwareSafetyPolicy(),
        support=tested_plugin.support_records()[0],
    )

    with pytest.raises(ProtocolError, match="identity changed"):
        adapter.get_system_info()
