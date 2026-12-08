"""Fixed equipment tables exposed by the SNMPv3 evidence profiles."""
from dataclasses import dataclass


@dataclass(frozen=True)
class EquipmentTable:
    check_id: str
    title: str
    inventory_key: str
    columns: dict[str, str]
    index_fields: tuple[str, ...]
    index_ranges: tuple[tuple[int, int], ...]


# RFC 4363 Q-BRIDGE-MIB. Names and row status describe static configuration.
_VLANS = EquipmentTable(
    "SNMP-VLANS", "SNMP statik VLAN yozuvlari", "snmpVlans",
    {"1.3.6.1.2.1.17.7.1.4.3.1.1": "name", "1.3.6.1.2.1.17.7.1.4.3.1.5": "rowStatus"},
    ("vlanId",), ((1, 4094),),
)

# IEEE 802.1AB-2005 LLDP-MIB. Port descriptions are advertised text.
_LLDP = EquipmentTable(
    "SNMP-LLDP", "SNMP LLDP qo‘shni yozuvlari", "snmpLldpNeighbors",
    {"1.0.8802.1.1.2.1.4.1.1.8": "portDescription", "1.0.8802.1.1.2.1.4.1.1.9": "systemName"},
    ("timeMark", "localPortNumber", "remoteIndex"), ((0, 4_294_967_295), (1, 4096), (1, 2_147_483_647)),
)

# CISCO-CDP-MIB. Cache rows carry the most recent advertised device and port labels.
_CDP = EquipmentTable(
    "SNMP-CDP", "SNMP Cisco CDP qo‘shni yozuvlari", "snmpCdpNeighbors",
    {"1.3.6.1.4.1.9.9.23.1.2.1.1.6": "deviceId", "1.3.6.1.4.1.9.9.23.1.2.1.1.7": "devicePort"},
    ("localIfIndex", "deviceIndex"), ((0, 2_147_483_647), (0, 2_147_483_647)),
)

EQUIPMENT_TABLES = {"bridge-lldp": (_VLANS, _LLDP), "bridge-lldp-cdp": (_VLANS, _LLDP, _CDP)}
