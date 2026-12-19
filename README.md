# swos-api

An independent, device-agnostic Python API for managing MikroTik SwOS devices.

> [!WARNING]
> The project is in pre-alpha development. Device support is deliberately
> limited to exact hardware and firmware combinations listed below.

## Architecture

This monorepo contains independently versioned Python distributions:

- `swos-core`: public API, transport, plugin contracts, and firmware safeguards
- `swos-cli`: command-line client built exclusively on `swos-core`
- `swos-ansible`: installable `swos.api` collection built exclusively on `swos-core`
- `swos-device-css106`: CSS106 device support

The CLI and Ansible integration never contain device-specific HTTP logic.
Device packages are discovered through Python entry points and declare the exact
model and firmware combinations they support.

See [the architecture documentation](docs/architecture.md) for details.
The independently derived
[CSS106 2.19 UI function matrix](docs/css106-2.19-ui-function-matrix.md) and its
[machine-readable manifest](docs/css106-2.19-ui-manifest.json) define field-level
read/write, validation, scaling, and frontend coverage. The
[2.20 qualification](docs/css106-2.20-qualification.md) uses the same UI contract.

## Ansible

`swos-ansible` 0.3.0 installs the `swos.api` collection into Python's
`ansible_collections` namespace. Its 17 modules provide normalized facts plus
check-mode-safe modules for names, ports, complete SNMP configuration, static hosts, RSTP,
forwarding, VLAN policy and tables, ACL rules, complete system configuration,
and administrator password rotation.

```yaml
- name: Gather switch facts
  swos.api.facts:
    url: http://192.0.2.10
    password: "{{ vault_swos_password }}"
  delegate_to: localhost

- name: Configure port 5 VLAN policy
  swos.api.vlan_port_policy:
    url: http://192.0.2.10
    password: "{{ vault_swos_password }}"
    port: 5
    mode: strict
    receive: untagged_only
    default_vlan_id: 10
    force_vlan_id: true
    egress: strip
  delegate_to: localhost

- name: Rotate the administrator password
  swos.api.admin_password:
    url: http://192.0.2.10
    password: "{{ vault_swos_old_password }}"
    new_password: "{{ vault_swos_new_password }}"
  no_log: true
  delegate_to: localhost
```

Both password inputs are marked `no_log`, and module results never contain a
password. Because the current password cannot be read for comparison,
`admin_password` validates and reports `changed: true` in check mode rather
than claiming same-password idempotence.

See [the Ansible integration documentation](docs/ansible.md) for installation,
module inventory, safety flags, and result behavior.

## Development setup

Python 3.11 through 3.14 and [uv](https://docs.astral.sh/uv/) 0.12.16 are
supported for development. The committed universal lock file covers the whole
workspace and the development tools.

```bash
uv sync --locked --all-packages
```

Workspace packages are installed editable. Published dependency declarations
remain in each distribution's `pyproject.toml`; local `swos-core` dependencies
resolve from the workspace during development.

Run the initial CLI:

```bash
swosctl --version
swosctl -o json --version
swosctl -o json-pretty --version
swosctl --device office system show
swosctl system show --device office
swosctl system rename "Office Switch" --device office
swosctl system configure --static-ip 192.0.2.10 --device office
swosctl system configure --address-mode static --static-ip 192.0.2.20 --device office
swosctl system configure --address-mode dhcp_with_fallback --readback-url http://192.0.2.10 --device office
swosctl system configure --igmp-snooping on --igmp-version v3 --device office
swosctl system password set --new-password-env NEW_SWOS_PASSWORD --device office
swosctl port list --device office
swosctl port rename 1 Uplink --device office
swosctl port configure 5 --flow-control on --device office
swosctl port configure 5 --negotiation forced --speed-bps 100000000 --duplex full --device office
swosctl port stats --device office
swosctl port stats --full --device office
swosctl sfp show --device office
swosctl forwarding show --device office
swosctl forwarding configure 5 --lock on --device office
swosctl forwarding configure 5 --lock-on-first off --egress-unlimited --device office
swosctl host list --device office
swosctl host add --mac 02:00:00:00:00:05 --vlan 10 --port 5 --device office
swosctl host remove --mac 02:00:00:00:00:05 --vlan 10 --device office
swosctl igmp list --device office
swosctl acl list --device office
swosctl rstp show --device office
swosctl rstp configure 5 --state enabled --device office
swosctl rstp configure-bridge --bridge-priority 36864 --device office
swosctl forwarding configure-matrix 5 --destination-port 1 --device office
swosctl forwarding configure-mirroring 5 --ingress on --target-port 4 --device office
swosctl snmp show --device office
swosctl snmp configure --enabled on --community-env SNMP_COMMUNITY --device office
swosctl snmp metadata set --contact "Network Operations" --device office
swosctl snmp metadata set --location "" --device office
swosctl vlan ports --device office
swosctl vlan list --device office
```

Global options may be placed before, between, or after command names. The two
`system show` forms above are equivalent.

Writes remain restricted to exact supported firmware unless the invocation
passes `--allow-untested-firmware-writes`.

`port stats` shows cumulative byte, packet, and aggregate error counters by
default. Add `--rates`, `--traffic`, `--sizes`, or `--errors` for individual
groups, or `--full` for the complete statistics response. These flags only
filter presentation; the core API always returns the complete normalized model.

Run all local checks:

```bash
uv lock --check
uv sync --locked --all-packages
uv run --no-sync ruff format --check .
uv run --no-sync ruff check .
uv run --no-sync mypy
uv run --no-sync pytest
uv build --all-packages --out-dir dist
uv run --no-sync twine check dist/*
uv run --no-sync --directory packages/ansible/src/ansible_collections/swos/api ansible-test sanity --python 3.11
```

## Configuration

Configuration is resolved in this order, with later values overriding earlier
ones:

```text
built-in defaults
< TOML defaults
< selected TOML device
< .env in the current working directory
< process environment
< explicit CLI options
```

See [the configuration documentation](docs/configuration.md) and
[`config.example.toml`](config.example.toml).

## Device support

New firmware versions never become supported implicitly. Each exact model and
firmware combination must be tested, registered in the relevant device plugin,
and released. See [the device plugin documentation](docs/device-plugins.md).

Currently supported:

| Device | Product code | Firmware | Build | Operations |
| --- | --- | --- | --- | --- |
| RB260GS | `CSS106-5G-1S` | `2.19` | `0x6a181cd5` | Complete practical local reads; guarded password, system, port, VLAN, RSTP, forwarding, ACL, name, complete SNMP, and static-host writes |
| RB260GS | `CSS106-5G-1S` | `2.20` | `0x6b11519b` | Same read and guarded write operations; [hardware results](docs/css106-2.20-qualification.md) |

The supported read surface includes system, management, health, port
configuration/state, complete statistics, SFP diagnostics, forwarding, port
lock, mirroring, bandwidth limits, VLANs, hosts, RSTP, SNMP, learned IGMP
groups, and ACL rules. See the
[CSS106 2.19 read-coverage matrix](docs/css106-2.19-read-coverage.md).
Device/port-name, port-configuration, complete SNMP configuration, and static-host
table writes use read-before-write, skip no-op POSTs, and verify the complete
relevant writable state after the change. Static-host mutations also require the
fresh adapter state to match the caller's expected baseline. Targets may use the
CSS106's copper ports 1-5 and SFP port 6. SNMP community write values are
accepted only through secret-bearing interfaces and are redacted from CLI and
Ansible write results. Normalized core reads, CLI `snmp show`, and Ansible SNMP
facts intentionally expose the configured value.

Per-port RSTP enable, bridge-global RSTP, forwarding lock, lock-on-first,
egress-rate, matrix, and mirroring writes are exposed. They require the
adapter's fresh configuration to match the CLI baseline, preserve the complete
endpoint group, skip no-ops, and verify complete-group readback. Per-port and
matrix operations accept ports 1-6.

Per-port VLAN policy writes cover `vlan`, `vlni`, `dvid`, `fvid`, and `vlnh`
for ports 1-6 and require an exact expected baseline, complete-group
serialization, no-op detection, and complete-group readback. Guarded whole-table
`/vlan.b` replacement is implemented with the same identity, baseline, no-op,
and full readback checks, with membership options for all six ports.

Guarded ACL replacement and typed CLI mutation commands are exposed. ACL ingress
accepts ports 1-6; full-table writes require an exact baseline and verify exact
ordered readback.

## License

[MIT](LICENSE)
