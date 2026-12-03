# Copyright 2019 Google Inc. All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Version 1.1.14

"""Fortigate generator."""

from __future__ import absolute_import
from __future__ import division
from __future__ import print_function
from __future__ import unicode_literals

import datetime
from absl import logging
import six

from capirca.lib import aclgenerator
from capirca.lib import nacaddr

_ACTION_TABLE = {
    'accept': 'accept',
    'deny': 'deny',
    'next': 'next',
    'reject': 'reject',
    'reject-with-tcp-rst': 'reject',  # set deny-tcp-with-icmp enable
}
_SP = '    '
_DEFAULT_COMMENT = ''
_SUPPORT_VERBATIM_TERM = False
_COMMENT_MAX_LENGTH = 1024
# Well-known prefix of the IPv6 addresses that NAT64 translates (RFC 6052).
_NAT64_PREFIX = nacaddr.IP('64:ff9b::/96')
# FortiOS rejects a custom service with more port ranges than this.
_MAX_SERVICE_PORT_RANGES = 16


class Error(Exception):
  """Generic error class."""


class FilterError(Error):
  """Generic pol Filter class."""


class FortiGateValueError(Error):
  """Raised when invalid values provided."""


class FortiGateFindServiceError(Error):
  """Raised when unable to get the service name."""


class FortiGateDuplicateTermError(Error):
  """Raised when duplicate term found."""


class FortiGatePortDoesNotExistError(Error):
  """Raised when port is not found in ports list."""


class FortiGateScheduleDateError(Error):
  """Raised expiration date is invalid."""


class FortigatePortMap():
  """Map port numbers to service names."""
  _PORTS_TCP = {
      '179': 'BGP',
      '53': 'DNS',
      '7': 'PING',
      '79': 'FINGER',
      '21': 'FTP',
      '70': 'GOPHER',
      '443': 'HTTPS',
      '194': 'IRC',
      '2049': 'NFS',
      '119': 'NNTP',
      '110': 'POP3',
      '1723': 'PPTP',
      '25': 'SMTP',
      '22': 'SSH',
      '517': 'TALK',
      '23': 'TELNET',
      '540': 'UUCP',
      '80': 'HTTP',
      '993': 'IMAPS',
      '3389': 'RDP',
      '3306': 'MYSQL',
      '1433': 'MS-SQL',
      '1812': 'RADIUS',
      '995': 'POP3S',
      '465': 'SMTPS',
      '389': 'LDAP',
      '69': 'TFTP',
      'all': 'ALL_TCP'
  }
  _PORTS_UDP = {
      '53': 'DNS',
      '7': 'PING',
      '500': 'IKE',
      '2049': 'NFS',
      '123': 'NTP',
      '520': 'RIP',
      '161': 'SNMP',
      '162': 'snmptrap',
      '514': 'SYSLOG',
      '517': 'TALK',
      '69': 'TFTP',
      '37': 'TIMESTAMP',
      '1812': 'RADIUS',
      '67': 'DHCP',
      'all': 'ALL_UDP'
  }
  _PORTS_SCTP = {
      #'53': 'DNS',
      #'7': 'PING',
      'all': 'ALL_SCTP'
  }
  _PROTO_MAP = {
      'icmp': 'ALL_ICMP',
      'icmpv6': 'ALL_ICMP6',
      #'gre': 'GRE',
      #'ip': 'ALL',
      'tcp': _PORTS_TCP,
      'udp': _PORTS_UDP,
      'sctp': _PORTS_SCTP
  }

  @staticmethod
  def get_protocol(protocol, port=None):
    """Converts a port number to a service name.

  Args:
    protocol: string representing protocol (tcp, udp, etc)
    port: integer representing the port number

  Returns:
    string

  Raises:
    FortiGateValueError: When unsupported protocol is used.
    FortiGatePortDoesNotExistError: if the port does not exist.
    FortiGateFindServiceError: when unable to find the requested service.
  """
    f_proto = FortigatePortMap._PROTO_MAP.get(protocol, None)
    if f_proto is None:
      raise FortiGateValueError(
          f'{protocol} protocol is unsupported, supported protocols = {list(FortigatePortMap._PROTO_MAP.keys())}'
      )

    if isinstance(f_proto, six.string_types):
      return f_proto
    if port:
      try:
        return f_proto[port]
      except KeyError as exc:
        raise FortiGatePortDoesNotExistError(f'Port {exc} does not exist') from exc
    else:
      raise FortiGateFindServiceError(
          f'service not found from {protocol} protocol and {port} port')


def _portrange_lines(protocol_ranges):
  """Returns the set <protocol>-portrange lines of a custom service.

  Args:
    protocol_ranges: list of (protocol, port range) pairs, sorted by protocol.

  Returns:
    A list of lines, one per protocol.
  """
  ranges_by_protocol = {}
  for protocol, port_range in protocol_ranges:
    ranges_by_protocol.setdefault(protocol, []).append(port_range)
  return [
      f'set {protocol.lower()}-portrange {" ".join(port_ranges)}'
      for protocol, port_ranges in ranges_by_protocol.items()
  ]


class ObjectsContainer():
  """A Container that holds service and network objects."""

  def __init__(self):
    self.verbose = True
    self._sys_settings = set()
    self._dict_addresses = set()
    self._dict_addrgrps = {}
    self._dict_services = {}
    self._dict_svcgrps = {}
    self._dict_schedules = {}

  def get_sys_settings(self):
    """Returns the collected addresses.

    """
    settings = []
    for setting in self._sys_settings:
      settings += [_SP + setting]

    return settings

  def get_fw_addresses(self, ip_v=4):
    """
    Returns the collected firewall addresses.

    Args:
        ip_v: an integer. version 4 or 6.

    Returns: a list. contains address objects.

    """
    addresses = []
    addresses_v = []
    for addr in self._dict_addresses:
      if ip_v == 4 and not isinstance(addr, nacaddr.IPv6):
        addresses_v += [addr]
      if ip_v == 6 and isinstance(addr, nacaddr.IPv6):
        addresses_v += [addr]

    for addr in sorted(addresses_v):
      addresses.extend(self.get_fw_address_obj(addr, self.verbose))

    return addresses

  def get_fw_address_obj(self, addr, verbose=True):
    """Gets firewall address objects.

    """
    addr_name = addr.with_prefixlen
    address = []
    address += [f'{_SP}edit "{addr_name}"']
    if verbose:
      addr_comment = _DEFAULT_COMMENT
      if len(addr.text):
        addr_comment += ' (' + addr.text + ')'
      comment_str = self.fix_comment_length(addr_comment)
      address += [f'{_SP * 2}set comment "{comment_str}"']
    if isinstance(addr, nacaddr.IPv4):
      # FortiOS stores an IPv4 subnet as "<address> <netmask>", converting
      # "<address>/<prefix length>" input to that form. Render it the same way
      # so that the configuration matches what the device shows.
      address += [
          f'{_SP * 2}set subnet {addr.network_address} {addr.netmask}'
      ]
    if isinstance(addr, nacaddr.IPv6):
      address += [f'{_SP * 2}set ip6 {addr_name}']
    address += [_SP + 'next']

    return address

  def get_fw_addrgrps(self, ip_v=4):
    """Returns the collected address groups."""
    addrgrps = []
    for addrgrp_name, addrgrp_item in self._dict_addrgrps.items():
      if addrgrp_item[0] == ip_v:
        address = addrgrp_item[1]
        addrgrps += [f'{_SP}edit "{addrgrp_name}"']
        if self.verbose:
          addrgrps += [f'{_SP * 2}set comment "{_DEFAULT_COMMENT}"']
        quoted_members = ('"' + v + '"' for v in address)
        addrgrps += [f'{_SP * 2}set member {" ".join(quoted_members)}']
        addrgrps += [_SP + 'next']

    return addrgrps

  def get_port_range(self, port):
    """
    Returns the port range as a string.

    If the input port is a single integer, returns that value.
    If the input port is a list of two integers, returns a range string (e.g. "1-10").

    :param port: The port number or list of port numbers
    :return: A string representing the port range
    """
    port_range = ''
    if len(port) == 1:
      port_range = str(port[0])
    elif len(port) > 1:
      port_range = str(port[0])
      if port[0] != port[1]:
        min_p, max_p = min(port[0], port[1]), max(port[0], port[1])
        port_range = f'{min_p}-{max_p}'

    return port_range

  def get_fw_services(self):
    """Returns the collected services."""
    fw_services = []
    for service_name in sorted(self._dict_services.keys()):
      fw_services += [_SP + 'edit ' + service_name]
      if self.verbose and _DEFAULT_COMMENT:
        fw_services += [f'{_SP * 2}set comment "{_DEFAULT_COMMENT}"']
      for service_item in self._dict_services[service_name]:
        fw_services += [_SP * 2 + service_item]
      fw_services += [_SP + 'next']

    return fw_services

  def get_fw_svcgrps(self):
    """Returns the collected service groups."""
    svcgrps = []
    for svcgrp, value in self._dict_svcgrps.items():
      svcgrps += [f'{_SP}edit {svcgrp}']
      if self.verbose and _DEFAULT_COMMENT:
        svcgrps += [f'{_SP * 2}set comment "{_DEFAULT_COMMENT}"']
      svcgrps += [_SP * 2 + value]
      svcgrps += [_SP + 'next']

    return svcgrps

  def get_fw_schedules(self):
    """Returns the collected schedules."""
    schedules = []
    for schedule_name, schedule_date in self._dict_schedules.items():
      schedules.extend([f'{_SP}edit {schedule_name}',
                        f'{_SP * 2}set end {schedule_date}',
                        f'{_SP}next'])
    return schedules

  def process_action_setting(self, action):
    """Process reject action."""
    found_action = _ACTION_TABLE.get(action)
    if found_action == 'reject':
      self._sys_settings.add('set deny-tcp-with-icmp enable')

    return action

  def generate_address_or_addrgrp(
      self,
      addrgrp_name,
      address,
      ip_v,
      max_members=0):
    """Generates an address or address groups.

    If max_members is set, a group with more members is split into groups
    named <addrgrp_name>-1, <addrgrp_name>-2, ... of at most max_members
    members each.

    Args:
      addrgrp_name: a string. name of address group
      address: a string. ipv4 or ipv6 address
      ip_v: an integer. 4 or 6 for ipVersion
      max_members: an integer. Most members of one address group, or 0 for no
        limit.

    Returns:
      A list of strings: the names the policy refers to.
    """
    if not address:
      return ['all']

    if len(address) == 1:
      return [address[0]]

    if not max_members or len(address) <= max_members:
      groups = {addrgrp_name: address}
    else:
      starts = range(0, len(address), max_members)
      groups = {
          f'{addrgrp_name}-{i}': address[start:start + max_members]
          for i, start in enumerate(starts, start=1)
      }

    for name, members in groups.items():
      if name not in self._dict_addrgrps:
        self._dict_addrgrps[name] = [ip_v, members]

    return list(groups)

  def get_defined_service(self, protocol, port):
    """return service if find service in defined map."""
    try:
      service = FortigatePortMap.get_protocol(protocol, port)
      return service
    except FortiGatePortDoesNotExistError:
      pass

    return None

  def add_service_to_fw_services(self, term_name, protocol_ports):
    """Adds custom services for the port ranges of a term.

    A term with more than _MAX_SERVICE_PORT_RANGES port ranges, counting all
    protocols together, gets services named <term_name>-svc-1,
    <term_name>-svc-2, ... of at most _MAX_SERVICE_PORT_RANGES port ranges
    each.

    Args:
      term_name: a string. name of the term.
      protocol_ports: a dict. port ranges of the term, by protocol.

    Returns:
      A list of strings: the names the policy refers to.
    """
    protocols = set()
    portranges = set()
    for protocol, portrange in protocol_ports.items():
      protocols.add(protocol)
      for range1 in portrange:
        portranges.add(str(range1))

    service_name = term_name + "-svc"
    protocol_ranges = []
    for protocol in sorted(protocol_ports):
      for port_range in sorted(protocol_ports[protocol]):
        protocol_ranges.append((protocol, str(port_range)))
    # A custom service holds only port ranges, and each port range carries its
    # own source ports (destination:source), so a split service needs nothing
    # copied from the others. A setting added to custom services later must
    # go into every split service, or the spillover services would miss it.
    if len(protocol_ranges) <= _MAX_SERVICE_PORT_RANGES:
      services = {service_name: protocol_ranges}
    else:
      starts = range(0, len(protocol_ranges), _MAX_SERVICE_PORT_RANGES)
      services = {
          f'{service_name}-{i}':
              protocol_ranges[start:start + _MAX_SERVICE_PORT_RANGES]
          for i, start in enumerate(starts, start=1)
      }

    for name, ranges in services.items():
      if name not in self._dict_services:
        self._dict_services[name] = _portrange_lines(ranges)

    return list(services)

  def add_protocol_number_service(self, term_name, protocol_number):
    """Add a protocol-number based service to services store."""
    service_name = f'{term_name}-proto{protocol_number}'
    if service_name not in self._dict_services:
      self._dict_services[service_name] = [
          'set protocol IP',
          f'set protocol-number {protocol_number}',
      ]
    return service_name

  def add_icmp_to_fw_services(
      self,
      protocol,
      icmp_type,
      normalized_icmptype,
      icmp_code):
    """
    Processes ICMP Additions to Firewall Services.

    """
    # icmp-types
    if not normalized_icmptype and not icmp_code:
      return 'ALL_ICMP6' if protocol == 'icmpv6' else 'ALL_ICMP'

    icmp_service_name = protocol + '-type-' + icmp_type + \
              (('-' + str(icmp_code)) if icmp_code else '')
    if icmp_service_name not in self._dict_services:
      protocol_set = []
      protocol_set += [f'set protocol {"ICMP6" if protocol == "icmpv6" else "ICMP"}']
      if normalized_icmptype:
        protocol_set += [f'set icmptype {normalized_icmptype}']
      if icmp_code:
        protocol_set += [f'set icmpcode {str(icmp_code)}']

      self._dict_services[icmp_service_name] = protocol_set

    return icmp_service_name

  def add_icmp_service_grp(self, term_name, icmp_service_grp):
    """
    Add an ICMP service group to the FortiGate configuration.

    Args:
        term_name (str): The name of the term.
        icmp_service_grp (list): A list of members to include in the service group.

    Returns:
        str: The name of the new service group, or the name of an existing one if it already exists.
    """
    icmp_service_grp_name = term_name + "-svcgrp"
    if icmp_service_grp_name not in self._dict_svcgrps:
      icmp_members = 'set member ' + (' ').join(sorted(icmp_service_grp))
      for key, value in self._dict_svcgrps.items():
        if icmp_members == value:
          return key
      self._dict_svcgrps[icmp_service_grp_name] = icmp_members

    return icmp_service_grp_name

  def add_expiration_to_fw_schedules(self, expiration):
    """Add expiry date to schedule store."""
    schedule_name = expiration[-10:] + '_' + expiration[:5]
    if schedule_name not in self._dict_schedules:
      self._dict_schedules[schedule_name] = expiration
    return schedule_name

  def fix_comment_length(self, comment):
    """Return a comment which is equal or shorter than _COMMENT_MAX_LENGTH.
       _COMMENT_MAX_LENGTH truncated as necessary.
    """
    clean_comment = comment.replace('"', "'").strip()
    return clean_comment[:_COMMENT_MAX_LENGTH]


# IP versions covered by each address family filter option.
_FILTER_ADDRESS_FAMILIES = {
    'inet': frozenset({4}),
    'inet6': frozenset({6}),
    'mixed': frozenset({4, 6}),
}


# The address that covers every address of an IP version.
_ANY_ADDRESS = {
    4: nacaddr.IP('0.0.0.0/0'),
    6: nacaddr.IP('::/0'),
}


def _subtract_excludes(addresses, excludes, ip_v):
  """Returns the addresses of one IP version after subtracting excludes.

  An empty addresses list means any address of ip_v (0.0.0.0/0 or ::/0) before
  excludes are subtracted.

  Args:
    addresses: list of nacaddr addresses.
    excludes: list of nacaddr addresses to subtract from addresses.
    ip_v: the IP version, 4 or 6, of the addresses to return.

  Returns:
    A sorted list of nacaddr addresses, each of them once.
  """
  addresses_v = [a for a in addresses if a.version == ip_v]
  if not addresses:
    addresses_v = [_ANY_ADDRESS[ip_v]]
  # Subtract every exclude from every address. nacaddr.AddressListExclude is
  # not used here: with collapse_addrs=False it can leave an address that is
  # inside an exclude if another address contains that address, and
  # policy.Term.AddressCleanup keeps such addresses apart.
  for exclude in excludes:
    if exclude.version == ip_v:
      addresses_v = nacaddr.RemoveAddressFromList(addresses_v, exclude)
  return sorted(set(addresses_v))


def _address_families(addresses, excludes):
  """Returns the address families in addresses after subtracting excludes.

  An empty addresses list means any address of both families (0.0.0.0/0 and
  ::/0) before excludes are subtracted.

  Args:
    addresses: list of nacaddr addresses.
    excludes: list of nacaddr addresses to subtract from addresses.

  Returns:
    A set of IP versions: 4, 6, both or neither.
  """
  return {
      ip_v for ip_v in (4, 6)
      if _subtract_excludes(addresses, excludes, ip_v)
  }


def _overlaps_nat64_prefix(addresses, excludes):
  """Returns whether the IPv6 addresses minus excludes overlap 64:ff9b::/96.

  If addresses is empty even before excludes are considered, it means any
  address.

  Args:
    addresses: list of nacaddr addresses.
    excludes: list of nacaddr addresses to subtract from addresses.

  Returns:
    True if an IPv6 address that is left overlaps the NAT64 prefix.
  """
  addresses_v6 = [a for a in addresses if a.version == 6]
  if not addresses:
    addresses_v6 = [nacaddr.IP('::/0')]
  remaining = nacaddr.AddressListExclude(
      addresses_v6,
      [a for a in excludes if a.version == 6],
      collapse_addrs=False)
  return any(a.overlaps(_NAT64_PREFIX) for a in remaining)


class Term(aclgenerator.Term):
  """Single Firewall Policy."""

  _PLATFORM = 'fortigate'
  _NGFW_MODE = 'profile-based'

  def __init__(
      self,
      term,
      object_container,
      platform,
      verbose=True,
      from_zone='',
      to_zone='',
      address_families=_FILTER_ADDRESS_FAMILIES['mixed'],
      maximum_address_group_members=0,
      nat64=False,
      policy_id=0,
  ):
    super().__init__(term)
    self._term = term
    self._obj_container = object_container
    self.platform = platform
    self._term.verbose = verbose
    self.from_zone = from_zone
    self.to_zone = to_zone
    self.address_families = address_families
    self.maximum_address_group_members = maximum_address_group_members
    self.nat64 = nat64

    self.id_ = policy_id

  def _get_services_name(self, protocols, destination_ports, source_ports):
    """Get the service name, if not exist create it.

    Args:
      protocols: list of protocols
      destination_ports: list of destination ports
      source_ports: list of source ports

    Returns:
      A sorted list of service names, or ['ALL'] if there are none.

    Raises:
      FortiGateValueError: If an unsupported protocol is encountered.
    """

    ports = set()
    # fortigate does not allow empty destination_ports
    if not destination_ports and source_ports:
      # source ports only, to set destination ports = 1-65535
      destination_ports.append((1, 65535))

    if len(destination_ports):
      for destination_port in destination_ports:
        dest_port_range = self._obj_container.get_port_range(destination_port)
        if source_ports:
          for source_port in source_ports:
            src_port_range = self._obj_container.get_port_range(source_port)
            ports.add(dest_port_range + ':' + src_port_range)
        else:
          ports.add(dest_port_range)

    if not ports:
      ports.add('all')

    ports = sorted(ports)

    services = set()
    portranges = {}
    for protocol in protocols:
      if protocol in {'icmp', 'icmpv6'} and not self._term.icmp_type:
        # Without icmp types, the term matches all ICMP or ICMPv6 messages,
        # which are the predefined services ALL_ICMP and ALL_ICMP6.
        services.add(FortigatePortMap.get_protocol(protocol))
      elif protocol in {'icmp', 'icmpv6'}:
        ip_v = 4 if protocol == 'icmp' else 6
        icmp_type_dict = {}
        for icmp_type in self._term.icmp_type:
          normalized_icmptype = self.NormalizeIcmpTypes(
              [icmp_type], protocols, ip_v)
          if normalized_icmptype:
            icmp_type_dict[icmp_type] = normalized_icmptype[0]

        icmp_service_grp = set()
        icmp_service_name = ''
        for icmp_type in sorted(  # pyrefly: ignore[no-matching-overload]
            icmp_type_dict, key=icmp_type_dict.get):
          if self._term.icmp_code:
            for each_code in sorted(self._term.icmp_code):
              icmp_service_name = self._obj_container.add_icmp_to_fw_services(
                  protocol, icmp_type, icmp_type_dict[icmp_type], each_code)
              icmp_service_grp.add(icmp_service_name)
          else:
            icmp_service_name = self._obj_container.add_icmp_to_fw_services(
                protocol,
                icmp_type,
                icmp_type_dict[icmp_type],
                self._term.icmp_code)
            icmp_service_grp.add(icmp_service_name)

        if len(icmp_service_grp) > 1:
          service = self._obj_container.add_icmp_service_grp(
              self._term.name, icmp_service_grp)
        else:
          service = icmp_service_name
        services.add(service)
      elif protocol in {'tcp', 'udp', 'sctp'}:
        for port in ports:
          service = self._obj_container.get_defined_service(protocol, port)
          if service:
            if service == 'ALL_SCTP':
              if protocol not in portranges:
                portranges[protocol] = set()
              portranges[protocol].add('1-65535')
            else:
              services.add(service)
          else:
            if protocol not in portranges:
              portranges[protocol] = set()
            portranges[protocol].add(port)
      else:
        proto_num = None
        if isinstance(protocol, int):
          proto_num = protocol
        elif str(protocol).isdigit():
          proto_num = int(protocol)
        elif protocol in aclgenerator.Term.PROTO_MAP:
          proto_num = aclgenerator.Term.PROTO_MAP[protocol]

        if proto_num is not None and proto_num >= 0:
          service = self._obj_container.add_protocol_number_service(
              self._term.name, proto_num)
          services.add(service)
        else:
          raise FortiGateValueError(f'Unsupported protocol: {protocol}')

    if portranges:
      services.update(self._obj_container.add_service_to_fw_services(
          self._term.name, portranges))

    return sorted(services) or ['ALL']

  def _generate_address_names(self, *addresses):
    """Generate the addresses names (object-network names)."""
    for group in addresses:
      for addr in group:
        if addr:
          self._obj_container._dict_addresses.add(addr)

  def _get_direction_address_lines(
      self, families, addr_field, group_name, addresses, excludes):
    """Returns the policy lines for the source or the destination addresses.

    Adds one line per family: addr_field, with a 6 suffix for IPv6, set to the
    address object or address groups for the addresses of that family that
    are left after subtracting excludes, which this registers in the object
    container, or to 'all' if there are neither addresses nor excludes of that
    family.

    Args:
      families: set of IP versions (4 and/or 6) to render. Each one must have
        addresses left after subtracting excludes, see _address_families.
      addr_field: 'srcaddr' or 'dstaddr'.
      group_name: name of the address group; the IPv6 one gets a 6 suffix.
      addresses: list of nacaddr addresses.
      excludes: list of nacaddr addresses excluded from addresses.

    Returns:
      A list of policy lines.

    Raises:
      FortiGateValueError: if a family in families has no addresses left
        after subtracting excludes.
    """
    lines = []
    for ip_v in sorted(families):
      suffix = '' if ip_v == 4 else '6'
      addresses_v = [a for a in addresses if a.version == ip_v]
      if any(a.version == ip_v for a in excludes):
        # A FortiGate address group can exclude addresses ("set exclude
        # enable"), but FortiOS refuses to change the members or the excluded
        # members of such a group while a policy uses it ("Can not modify
        # members or exclude-members, this exclusion addrgrp is referenced"),
        # and that one error fails the whole config update. So subtract the
        # excludes here and render the addresses that are left.
        addresses_v = _subtract_excludes(addresses, excludes, ip_v)
        # No addresses are rendered as 'all' below. So if nothing is left,
        # stop: the policy would match every address instead of none.
        if not addresses_v:
          raise FortiGateValueError(
              f'Term {self._term.name} has no addresses left for '
              f'{addr_field}{suffix} after subtracting excludes.')
      self._generate_address_names(addresses_v)
      # ['all'] if there are neither addresses nor excludes of this family.
      names = self._obj_container.generate_address_or_addrgrp(
          group_name + suffix,
          [a.with_prefixlen for a in addresses_v],
          ip_v,
          self.maximum_address_group_members)
      members = ' '.join(f"'{name}'" for name in names)
      lines += [f'{_SP * 2}set {addr_field}{suffix} {members}']
    return lines

  def _get_address_lines(self, families):
    """Returns the dstaddr and srcaddr lines of the policy for families."""
    dst_lines = self._get_direction_address_lines(
        families,
        'dstaddr',
        self._term.name + '-dstgrp',
        self._term.destination_address,
        self._term.destination_address_exclude,
    )
    src_lines = self._get_direction_address_lines(
        families,
        'srcaddr',
        self._term.name + '-srcgrp',
        self._term.source_address,
        self._term.source_address_exclude,
    )
    return dst_lines + src_lines

  def _process_verbatim_term(self):
    """Process verbatim term output"""
    # If Term includes verbatim token only
    # Warning and skip this term
    if not _SUPPORT_VERBATIM_TERM:
      logging.warning(
          'WARNING: Term %s is a verbatim term. '
          'term will not be rendered.',
          self.term.name)
      return ''
    # output verbatim term and warning
    output = []
    for verbatim_line in self.term.verbatim:
      platform, contents = verbatim_line
      if platform == self._PLATFORM:
        output += [str(contents)]
    logging.warning(
        'WARNING: Term %s is a verbatim term. '
        'to ensure the term output is'
        'valid FortiGate items.', self.term.name)
    return (_SP * 2 + ('\n' + _SP * 2).join(output)) if output else ''

  def _process_verbatim_item(self):
    """Process verbatim output"""
    # Term verbatim output
    output = []
    if self.term.verbatim:
      for verbatim_line in self.term.verbatim:
        platform, contents = verbatim_line
        if platform == self._PLATFORM:
          output += [_SP * 2 + str(contents)]

    return output

  def _convert_date(self, expiration):
    """Covert date format yyyy-mm-dd hh:mi to hh:mi yyyy/mm/dd."""
    try:
      schedule_date = expiration.strftime('%H:%M %Y/%m/%d')
      return schedule_date
    except ValueError as e:
      raise FortiGateScheduleDateError('Expiration is invalid datetime format.') from e

  def _enables_nat64(self, action, families):
    """Returns whether the policy gets "set nat64 enable".

    With central NAT, FortiGate translates a NAT64 session only if it matches
    an accept policy that enables NAT64. So with the nat64 option, accept
    policies with IPv4 and IPv6 addresses enable it if their IPv6 destination
    addresses can include a NAT64 address.

    Args:
      action: the action of the policy, as process_action_setting returns it.
      families: set of IP versions (4 and/or 6) the policy renders.
    """
    if not self.nat64 or action != 'accept':
      return False
    # FortiGate rejects a policy that enables NAT64 without both IPv4 and IPv6
    # addresses ("IPv4 and IPv6 addresses must be specified when NAT64 is
    # enable"), and that one error fails the whole config push.
    if families != {4, 6}:
      return False
    return _overlaps_nat64_prefix(
        self._term.destination_address,
        self._term.destination_address_exclude,
    )

  def __str__(self):
    lines = []

    # process verbatim term
    if self.term.verbatim and (
        not self.term.protocol or not self.term.action):
      return self._process_verbatim_term()

    # Not support next action, skip this term
    if self._term.action[0] == 'next':
      return ''

    lines += [f'{_SP * 2}set name {self._term.name}']
    # Owner (implement as comment)
    if not self._term.comment:
      self._term.comment = [_DEFAULT_COMMENT]
    if self._term.owner:
      self._term.comment += [f'Owner: {self._term.owner}']
    if self._term.comment and self._term.verbose:
      clean_comment = self._obj_container.fix_comment_length(
          ' '.join(self._term.comment)
      )
      lines += [f'{_SP * 2}set comments "{clean_comment}"']
    # fortigate local-in policy exception
    if self.platform == 'fortigatelocalin':
      dst_intf = self._term.destination_interface or 'any'
      lines += [f'{_SP * 2}set intf {dst_intf}']
    else:
      # Explicit term interfaces take precedence; otherwise scope the rule to
      # the header's zone pair.
      src_intf = self._term.source_interface or self.from_zone or 'any'
      dst_intf = self._term.destination_interface or self.to_zone or 'any'
      lines += [f'{_SP * 2}set srcintf {src_intf}']
      lines += [f'{_SP * 2}set dstintf {dst_intf}']

    # ICMPv6 is only IPv6 and ICMP only IPv4, so a filter of the other address
    # family leaves the term out.
    if 'icmpv6' in self._term.protocol and 6 not in self.address_families:
      logging.warning(
          'WARNING: Term %s will not be rendered, as it has protocol icmpv6 '
          'and the filter is inet.', self._term.name)
      return ''
    if 'icmp' in self._term.protocol and 4 not in self.address_families:
      logging.warning(
          'WARNING: Term %s will not be rendered, as it has protocol icmp '
          'and the filter is inet6.', self._term.name)
      return ''

    # Emit a srcaddr and a dstaddr line for each address family that both the
    # source and the destination addresses have (see _address_families).
    # Leave out a family that either one lacks, even if only because of
    # excludes: an IPv4 source cannot talk to an IPv6 destination anyway.
    families = _address_families(
        self._term.source_address,
        self._term.source_address_exclude,
    ) & _address_families(
        self._term.destination_address,
        self._term.destination_address_exclude,
    )
    if not families:
      logging.warning(
          'WARNING: Term %s will not be rendered, as its source and '
          'destination addresses have no address family in common.',
          self._term.name)
      return ''
    # An inet or inet6 filter also leaves out the other family.
    families &= self.address_families
    if not families:
      logging.warning(
          'WARNING: Term %s will not be rendered, as its addresses are not '
          'of the address family of the filter.', self._term.name)
      return ''
    lines += self._get_address_lines(families)

    action = self._obj_container.process_action_setting(
        self._term.action[0])
    action_str = action if action == 'accept' else 'deny'
    lines += [f'{_SP * 2}set action {action_str}']
    if action == 'reject':
      lines += [_SP * 2 + 'set send-deny-packet enable']
    if self._enables_nat64(action, families):
      lines += [_SP * 2 + 'set nat64 enable']

    services = self._get_services_name(
        sorted(self._term.protocol),
        self._term.destination_port,
        self._term.source_port,
    )
    if services:
      if self._NGFW_MODE == 'policy-based':
        lines += [_SP * 2 + 'set enforce-default-app-port disable']
      # Each service is a separate quoted value: set service 'HTTP' 'HTTPS'.
      quoted_services = ' '.join(f"'{name}'" for name in services)
      lines += [f'{_SP * 2}set service {quoted_services}']
    else:
      if self._NGFW_MODE == 'policy-based':
        lines += [_SP * 2 + 'set enforce-default-app-port enable']

    if (self._NGFW_MODE == 'policy-based'
        and self._term.fortigate_application_id):
      app_ids = ' '.join(
          str(v) for v in sorted(self._term.fortigate_application_id)
      )
      lines += [f'{_SP * 2}set application {app_ids}']

    schedule_val = 'always'
    if self._term.expiration:
      schedule_date = self._convert_date(self._term.expiration)
      schedule_val = self._obj_container.add_expiration_to_fw_schedules(
          schedule_date)
    lines += [f'{_SP * 2}set schedule {schedule_val}']

    if self._term.logging:
      if self._term.logging == 'log-both':
        lines += [_SP * 2 + 'set logtraffic all']
        lines += [_SP * 2 + 'set logtraffic-start enable']
      elif self._term.logging == 'disable':
        lines += [_SP * 2 + 'set logtraffic disable']
      else:
        lines += [_SP * 2 + 'set logtraffic all']

    return '\n'.join(lines)


class Fortigate(aclgenerator.ACLGenerator):
  """A Fortigate policy object."""

  _PLATFORM = 'fortigate'
  _NGFW_MODE = 'profile-based'
  _DEFAULT_PROTOCOL = 'ALL'
  _TERM_MAX_LENGTH = 35
  _TERM_PREFIX_LENGTH = 16
  SUFFIX = '.fcl'

  def __init__(self, *args, **kwargs):
    self._obj_container = ObjectsContainer()
    self.from_zone = ''
    self.to_zone = ''
    super().__init__(*args, **kwargs)

  def _BuildTokens(self):
    """Build supported tokens for platform.

  Returns:
    tuple containing both supported tokens and sub tokens.
  """
    supported_tokens, supported_sub_tokens = super()._BuildTokens()
    supported_tokens |= {'interface',
                         'source_interface',
                         'destination_interface',
                         'source_address_exclude',
                         'destination_address_exclude',
                         'icmp_type',
                         'icmp_code',
                         'fortigate_application_id'}

    supported_sub_tokens.update({
        'option': {'established', 'tcp-established'},
        # Warning, some of these are mapped
        # differently. See _ACTION_TABLE
        'action': {'accept', 'deny', 'next', 'reject', 'reject-with-tcp-rst'},
    })

    return supported_tokens, supported_sub_tokens

  def _TranslatePolicy(self, pol, exp_info):
    """Translate Capirca pol to fortigate pol."""
    self.fortigate_policies = []
    current_date = datetime.datetime.utcnow().date()
    exp_info_date = current_date + datetime.timedelta(weeks=exp_info)

    term_dup_check = set()

    for header, terms in pol.filters:
      if self._PLATFORM not in header.platforms:
        continue

      # fortigate option format:
      #   target:: fortigate from-id n
      # target:: fortigate from-id n ngfw-mode profile-based |
      # policy-based
      # maximum-address-group-members n: address groups with more than n
      # members are split into groups of at most n members. Use it for
      # FortiGates that limit the size of an address group.
      # nat64: an accept policy with IPv4 and IPv6 addresses gets "set nat64
      # enable" if its IPv6 destination addresses overlap 64:ff9b::/96. Use it
      # for zone pairs that carry NAT64 traffic through central NAT. It has no
      # effect with inet or inet6. fortigatelocalin does not take it.
      filter_options = header.FilterOptions(self._PLATFORM)

      verbose = True
      if 'noverbose' in filter_options:
        filter_options.remove('noverbose')
        verbose = False

      self._obj_container.verbose = verbose

      unique_term_prefixes = False
      if 'unique-term-prefixes' in filter_options:
        unique_term_prefixes = True
        filter_options.remove('unique-term-prefixes')

      nat64 = False
      if 'nat64' in filter_options:
        if self._PLATFORM == 'fortigatelocalin':
          raise FilterError(
              'fortigatelocalin does not support the nat64 filter option')
        nat64 = True
        filter_options.remove('nat64')

      # inet, inet6 or mixed: the address families the policies cover. mixed,
      # the default, renders each family that a term's source and
      # destination addresses have in common.
      address_family_options = [
          option for option in filter_options
          if option in _FILTER_ADDRESS_FAMILIES
      ]
      if len(address_family_options) > 1:
        raise FilterError(
            'FortiGate takes at most one address family: inet, inet6 or '
            'mixed')
      address_family = 'mixed'
      if address_family_options:
        address_family = address_family_options[0]
        filter_options.remove(address_family)

      # The above processing handles filter options that take no argument.
      # Next we focus on the options that do take an argument, and start by
      # associating each option with its argument.
      if len(filter_options) % 2 != 0:
        raise FilterError(
            'FortiGate filter options with arguments must be key-value pairs'
        )
      my_filter = {}
      for filter_key, filter_val in zip(
          filter_options[::2], filter_options[1::2]
      ):
        if filter_key in my_filter:
          raise FilterError(
              'Fortigate filter arguments are duplicated: ' + filter_key
          )
        my_filter[filter_key] = filter_val

      # from_zone and to_zone scope each rule via srcintf/dstintf (unless the
      # term sets source_interface/destination_interface) and, when
      # unique-term-prefixes is enabled, seed unique term prefixes and policy
      # IDs.
      self.from_zone = ''
      self.to_zone = ''
      # The next policy ID is local to this translation, because several
      # policies can be translated at the same time in one process.
      # default from-id is 0
      next_policy_id = 0
      # default ngfw_mode = profile-based
      self.ngfw_mode = 'profile-based'
      # default: no limit on the members of an address group
      maximum_address_group_members = 0
      for filter_key, filter_val in my_filter.items():
        if filter_key == 'from-id':
          from_id = int(filter_val)
          if from_id < 1:
            raise FilterError(
                'FortiGate from-id must be more than zero')
          next_policy_id = from_id
        elif filter_key == 'ngfw-mode':
          if filter_val not in ['profile-based', 'policy-based']:
            raise FilterError('FortiGate ngfw-mode only supports profile-based or policy-based')
          self.ngfw_mode = filter_val
        elif filter_key == 'from-zone':
          self.from_zone = filter_val
        elif filter_key == 'to-zone':
          self.to_zone = filter_val
        elif filter_key == 'maximum-address-group-members':
          # isdigit() alone also accepts digits like '²', which int() rejects.
          is_number = filter_val.isascii() and filter_val.isdigit()
          if not is_number or int(filter_val) < 1:
            raise FilterError(
                'FortiGate maximum-address-group-members must be a whole '
                'number of 1 or more')
          maximum_address_group_members = int(filter_val)
        else:
          raise FilterError(
              'FortiGate only supports from-id, ngfw-mode, from-zone, to-zone'
              ' and maximum-address-group-members filters'
          )

      if bool(self.from_zone) != bool(self.to_zone):
        raise FilterError('from-zone and to-zone must both be set.')
      if unique_term_prefixes and (not self.from_zone or not self.to_zone):
        raise FilterError(
            'unique-term-prefixes requires from-zone and to-zone to be set.'
        )

      if (
          'from-id' not in my_filter
          and unique_term_prefixes
          and self.from_zone
          and self.to_zone
      ):
        zone_hash = int(self.HexDigest(self.from_zone + self.to_zone, 8), 16)
        next_policy_id = ((zone_hash % 200000) + 1) * 10000

      Term._NGFW_MODE = self.ngfw_mode

      for term in terms:
        # Skip terms that are not active on this platform, as
        # ACLGenerator.__init__ does. It does not check their keywords, so
        # rendering them could silently ignore unsupported keywords.
        if term.platform and self._PLATFORM not in term.platform:
          continue
        if self._PLATFORM in term.platform_exclude:
          continue
        if unique_term_prefixes and self.from_zone and self.to_zone:
          avail_prefix_len = self._TERM_MAX_LENGTH - 1 - len(term.name)
          prefix_len = max(4, min(self._TERM_PREFIX_LENGTH, avail_prefix_len))
          prefix = self.HexDigest(self.from_zone + self.to_zone, prefix_len)
          term.name = f'{prefix}-{term.name}'
        term.name = self.FixTermLength(term.name, truncate=True)

        filter_name = header.FilterName(self._PLATFORM)
        if term.stateless_reply:
          logging.warning(
              'WARNING: Term %s in policy %s is a stateless reply '
              'term and will not be rendered. FortiGates are stateful',
              term.name,
              filter_name)
          continue
        if set(['established', 'tcp-established']).intersection(term.option):
          logging.debug(
              'Skipping established term %s because FortiGate is stateful.',
              term.name,
          )
          continue
        if term.expiration:
          if term.expiration <= exp_info_date:
            logging.info(
                'INFO: Term %s in policy %s expires '
                'in less than two weeks.',
                term.name, filter_name)
          if term.expiration <= current_date:
            logging.warning(
                'WARNING: Term %s in policy %s is expired and '
                'will not be rendered.',
                term.name, filter_name)
            continue
        if term.name in term_dup_check:
          raise FortiGateDuplicateTermError(f"You have a duplicate term: {term.name}")
        term_dup_check.add(term.name)

        new_term = Term(
            term,
            self._obj_container,
            self._PLATFORM,
            verbose,
            from_zone=self.from_zone,
            to_zone=self.to_zone,
            address_families=_FILTER_ADDRESS_FAMILIES[address_family],
            maximum_address_group_members=maximum_address_group_members,
            nat64=nat64,
            policy_id=next_policy_id,
        )
        # ID 0 means auto-assign, so it is not incremented.
        if next_policy_id > 0:
          next_policy_id += 1

        self.fortigate_policies += [(header, term.name, new_term)]

  def _get_fw_policies(self):
    target_policies = []
    for (_, _, term) in self.fortigate_policies:
      term_str = str(term)
      if term_str != '':
        target_policies += [_SP + f'edit {term.id_}']
        target_policies += [term_str]
        target_policies += [_SP + 'next']

    return target_policies

  def __str__(self):
    fw_policies = self._get_fw_policies()

    start_sys_settings = ['config system settings']
    start_addresses_v4 = ['config firewall address']
    start_addresses_v6 = ['config firewall address6']
    start_addrgrps_v4 = ['config firewall addrgrp']
    start_addrgrps_v6 = ['config firewall addrgrp6']
    start_services = ['config firewall service custom']
    start_svcgrps = ['config firewall service group']
    start_schedules = ['config firewall schedule onetime']
    start_policies = []
    if self._NGFW_MODE == 'profile-based':
      start_policies = ['config firewall policy']
    else:
      start_policies = ['config firewall security-policy']
    end = ['end']

    sys_settings = []
    if self._obj_container.get_sys_settings():
      sys_settings = start_sys_settings + \
               self._obj_container.get_sys_settings() + \
               end + ['']

    fw_addresses = []
    if self._obj_container.get_fw_addresses(4):
      fw_addresses += start_addresses_v4 + \
              self._obj_container.get_fw_addresses(4) + \
              end + ['']
    if self._obj_container.get_fw_addresses(6):
      fw_addresses += start_addresses_v6 + \
              self._obj_container.get_fw_addresses(6) + \
              end + ['']

    fw_addr_grps = []
    if self._obj_container.get_fw_addrgrps(4):
      fw_addr_grps += start_addrgrps_v4 + \
              self._obj_container.get_fw_addrgrps(4) + \
              end + ['']
    if self._obj_container.get_fw_addrgrps(6):
      fw_addr_grps += start_addrgrps_v6 + \
              self._obj_container.get_fw_addrgrps(6) + \
              end + ['']

    fw_services = []
    if self._obj_container.get_fw_services():
      fw_services = start_services + \
              self._obj_container.get_fw_services() + \
              end + ['']

    fw_svc_grps = []
    if self._obj_container.get_fw_svcgrps():
      fw_svc_grps = start_svcgrps + \
              self._obj_container.get_fw_svcgrps() + \
              end + ['']

    fw_schedules = []
    if self._obj_container.get_fw_schedules():
      fw_schedules = start_schedules + \
               self._obj_container.get_fw_schedules() + \
               end + ['']

    fw_policies = start_policies + fw_policies + end

    target = sys_settings + fw_addresses + fw_addr_grps + \
         fw_services + fw_svc_grps + fw_schedules + fw_policies

    return '\n'.join(target)
