# Copyright 2019 Google Inc. All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Unittest for fortigate policy rendering module."""

from __future__ import absolute_import
from __future__ import division
from __future__ import print_function
from __future__ import unicode_literals

import re
import string
import textwrap
import unittest
from unittest import mock

from absl.testing import absltest
from capirca.lib import fortigate
from capirca.lib import nacaddr
from capirca.lib import naming
from capirca.lib import policy


GOOD_HEADER = """
header {
  comment:: "this is a test acl"
  target:: fortigate from-id 2
}
"""

GOOD_HEADER_1 = """
header {
  comment:: "this is a test acl"
  target:: fortigate ngfw-mode policy-based
}
"""

BAD_HEADER = """
header {
  comment:: "this is a test acl"
  target:: fortigate edge-filter
}
"""

TERM_TEMPLATE = """
term good-term-2 {{
  source-interface:: {src_interface}
  destination-interface:: {dest_interface}
  protocol:: {protocol}
  destination-address:: {dest_addr}
  destination-port:: {dest_port}
  source-address:: {src_addr}
  source-port:: {src_port}
  action:: {action}
  logging:: {logging}
}}
"""

_SP = '    '

EXP_INFO = 2


class CustomFormatter(string.Formatter):
  """
  Checks the custom formatter for fortigate output.

  """
  DEFAULT_VALUES = {
      'src_interface': 'wan1',
      'dest_interface': 'wan2',
      'protocol': 'tcp',
      'src_addr': 'SOME_HOST',
      'dest_addr': 'SOME_HOST',
      'src_port': 'HTTP',
      'dest_port': 'HTTP',
      'action': 'accept',
      'logging': 'true'
  }

  def format(*args, **kwargs):
    if 'remove_fields' in kwargs or 'add_fields' in kwargs:
      args = list(args)

    if 'remove_fields' in kwargs:
      for field in kwargs['remove_fields']:
        remove_regex = '.*' + field + '.*'
        args[1] = re.sub(remove_regex, '', args[1])

    if 'add_fields' in kwargs:
      add_fields_string = ""
      for field, value in kwargs['add_fields'].items():
        add_fields_string += "  " + field + ":: " + value + "\n"
      args[1] = args[1][:-3] + add_fields_string + args[1][-3:]

    return string.Formatter.format(*args, **kwargs)

  def get_value(self, key, args, kwds):
    try:
      return kwds[key]
    except KeyError:
      return self.DEFAULT_VALUES[key]


class FortigateTest(unittest.TestCase):
  """
  Fortigate test class.

  """
  def setUp(self):
    self.naming = mock.create_autospec(naming.Naming)

    def get_addr_side_eff(host):
      hosts = {
          'SOME_HOST': [nacaddr.IP('10.0.0.0/8')],
          'SOME_HOST2': [nacaddr.IP('20.0.0.0/8')],
          'SOME_HOST6': [nacaddr.IP('fec0::/10')],
          'SOME_EXCLUDE6': [nacaddr.IP('fec0:1::/32')],
      }
      return hosts[host]

    def get_port_side_eff(*args):
      hosts = {
          'HTTP': ['80'],
          'HTTPS': ['443'],
          'SSH': ['22'],
          'WHOIS': ['43']
      }
      return hosts[args[0]]

    self.naming.GetNetAddr.side_effect = get_addr_side_eff
    self.naming.GetServiceByProto.side_effect = get_port_side_eff
    self.fmt = CustomFormatter()

  def testGoodHeader(self):
    """
    Tests a good header value.

    """
    term = self.fmt.format(TERM_TEMPLATE)
    acl = fortigate.Fortigate(policy.ParsePolicy(GOOD_HEADER + term,
                                                 self.naming), EXP_INFO)

    expected_sig = 'edit 2'

    get_net_calls = [mock.call('SOME_HOST')] * 2
    get_server_by_proto_calls = [mock.call('HTTP', 'tcp')] * 2

    self.assertIn(expected_sig, str(acl), '[%s]' % str(acl))
    self.naming.GetNetAddr.assert_has_calls(get_net_calls)
    self.naming.GetServiceByProto.assert_has_calls(get_server_by_proto_calls)

  def testBadHeader(self):
    """
    Tests a bad header value.

    """
    term = self.fmt.format(TERM_TEMPLATE)
    parsed_p = policy.ParsePolicy(BAD_HEADER + term,
                                  self.naming)

    self.assertRaises(fortigate.FilterError,
                      fortigate.Fortigate,
                      parsed_p,
                      EXP_INFO)

  def testAction(self):
    """
    Tests the action detection.

    """
    accept_term = self.fmt.format(TERM_TEMPLATE, action='accept')
    deny_term = self.fmt.format(TERM_TEMPLATE, action='deny')
    reject_term = self.fmt.format(TERM_TEMPLATE, action='reject')

    accept_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + accept_term,
                           self.naming), EXP_INFO)
    deny_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + deny_term,
                           self.naming), EXP_INFO)
    reject_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + reject_term,
                           self.naming), EXP_INFO)

    accept_sig = 'set action accept'
    deny_sig = 'set action deny'
    reject_sig = 'set send-deny-packet enable'
    reject_sys_sig = ('config system settings\n' +
                      _SP + 'set deny-tcp-with-icmp enable\n' +
                      'end\n')

    self.assertIn(
        accept_sig, str(accept_acl), '[%s]' % str(accept_acl))
    self.assertIn(
        deny_sig, str(deny_sig), '[%s]' % str(deny_acl))
    self.assertIn(
        reject_sys_sig, str(reject_acl), '[%s]' % str(reject_acl))
    self.assertTrue(
        deny_sig in str(reject_acl) and reject_sig in str(reject_acl),
        '[%s]' % str(reject_acl))

  def testAddresses(self):
    """
    Tests an address object.

    """
    diff_addr_term = self.fmt.format(TERM_TEMPLATE,
                                     src_addr='SOME_HOST',
                                     dest_addr='SOME_HOST2')
    same_addr_term = self.fmt.format(TERM_TEMPLATE,
                                     src_addr='SOME_HOST2',
                                     dest_addr='SOME_HOST2')
    any_src_term = self.fmt.format(TERM_TEMPLATE,
                                   remove_fields=('src_addr',))
    any_dest_term = self.fmt.format(TERM_TEMPLATE,
                                    remove_fields=('dest_addr',))
    # testing for IPv6
    same_addr6_term = self.fmt.format(TERM_TEMPLATE,
                                      src_addr='SOME_HOST6',
                                      dest_addr='SOME_HOST6')

    diff_addr_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + diff_addr_term,
                           self.naming), EXP_INFO)

    same_addr_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + same_addr_term,
                           self.naming), EXP_INFO)

    any_src_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + any_src_term,
                           self.naming), EXP_INFO)

    any_dest_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + any_dest_term,
                           self.naming), EXP_INFO)

    same_addr6_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + same_addr6_term,
                           self.naming), EXP_INFO)

    src_sig = "set srcaddr '10.0.0.0/8'"
    dest_sig = "set dstaddr '20.0.0.0/8'"
    any_dest_sig = "set dstaddr 'all'"
    any_src_sig = "set srcaddr 'all'"
    src_sig_v6 = "set srcaddr6 'fec0::/10'"
    dest_sig_v6 = "set dstaddr6 'fec0::/10'"

    expected_addr_config = textwrap.dedent("""\
        config firewall address
            edit "10.0.0.0/8"
                set comment ""
                set subnet 10.0.0.0 255.0.0.0
            next
            edit "20.0.0.0/8"
                set comment ""
                set subnet 20.0.0.0 255.0.0.0
            next
        end""")
    self.assertIn(expected_addr_config, str(diff_addr_acl))

    expected_addr6_config = textwrap.dedent("""\
        config firewall address6
            edit "fec0::/10"
                set comment ""
                set ip6 fec0::/10
            next
        end""")
    self.assertIn(expected_addr6_config, str(same_addr6_acl))

    self.assertTrue(
        src_sig in str(diff_addr_acl) and dest_sig in str(diff_addr_acl),
        '[%s]' % str(diff_addr_acl))
    # [] check acl generate one 'set subnet' for dup addresses
    self.assertEqual(
        str(same_addr_acl).count('set subnet'), 1)
    self.assertIn(
        any_src_sig, str(any_src_acl), '[%s]' % str(any_src_acl))
    self.assertIn(
        any_dest_sig, str(any_dest_acl), '[%s]' % str(any_dest_acl))
    self.assertTrue(
        src_sig_v6 in str(same_addr6_acl)
        and dest_sig_v6 in str(same_addr6_acl),
        '[%s]' % str(same_addr6_acl))

  def testServices(self):
    """
    Tests services objects.

    """
    dest_only_term = self.fmt.format(TERM_TEMPLATE,
                                     dest_port='HTTP',
                                     remove_fields=('src_port',))
    diff_port_term = self.fmt.format(TERM_TEMPLATE,
                                     dest_port='HTTP HTTPS',
                                     remove_fields=('src_port',))
    dup_port_term = self.fmt.format(TERM_TEMPLATE,
                                    src_port='HTTP',
                                    dest_port='HTTP')
    icmp_term = self.fmt.format(TERM_TEMPLATE,
                                protocol='icmp',
                                add_fields={'icmp-type': 'echo-request'},
                                remove_fields=('src_addr', 'dest_addr',
                                               'dest_port', 'src_port'))
    ip_term = self.fmt.format(TERM_TEMPLATE,
                              remove_fields=('dest_port', 'src_port'))
    custom_port_term = self.fmt.format(TERM_TEMPLATE, src_port='WHOIS')
    # print("\icmp_term=========\n", icmp_term)

    dest_only_acl = fortigate.Fortigate(policy.ParsePolicy(
        GOOD_HEADER + dest_only_term,
        self.naming), EXP_INFO)
    diff_acl = fortigate.Fortigate(policy.ParsePolicy(
        GOOD_HEADER + diff_port_term,
        self.naming), EXP_INFO)
    dup_acl = fortigate.Fortigate(policy.ParsePolicy(
        GOOD_HEADER + dup_port_term,
        self.naming), EXP_INFO)
    icmp_acl = fortigate.Fortigate(policy.ParsePolicy(
        GOOD_HEADER + icmp_term,
        self.naming), EXP_INFO)
    ip_acl = fortigate.Fortigate(policy.ParsePolicy(
        GOOD_HEADER + ip_term,
        self.naming), EXP_INFO)

    custom_port_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + custom_port_term, self.naming),
        EXP_INFO,
    )

    dest_only_sig = "set service 'HTTP'\n"
    diff_sig = "set service 'HTTP' 'HTTPS'\n"
    dup_sig = "set service 'good-term-2-svc'\n"
    icmp_sig = "set service 'icmp-type-echo-request'\n"
    ip_sig = "set service 'ALL_TCP'\n"
    custom_port_sig = textwrap.dedent("""\
        config firewall service custom
            edit good-term-2-svc
                set tcp-portrange 80:43
            next
        """)

    self.assertIn(
        dest_only_sig, str(dest_only_acl), '[%s]' % str(dest_only_acl))
    self.assertIn(
        diff_sig, str(diff_acl), '[%s]' % str(diff_acl))
    self.assertIn(
        dup_sig, str(dup_acl), '[%s]' % str(dup_acl))
    self.assertIn(
        icmp_sig, str(icmp_acl), '[%s]' % str(icmp_acl))
    self.assertIn(
        ip_sig, str(ip_acl), '[%s]' % str(ip_acl))
    self.assertIn(
        custom_port_sig, str(custom_port_acl), '[%s]' % str(custom_port_acl))

  def testInterfaces(self):
    """
    Tests interfaces.

    """
    no_interfaces_term = self.fmt.format(TERM_TEMPLATE,
                                         remove_fields=('src_interface',
                                                        'dest_interface'))
    # print("no_interfaces_term=", no_interfaces_term)
    src_only_int_term = self.fmt.format(TERM_TEMPLATE,
                                        src_interface='wan1',
                                        remove_fields=('dest_interface',))
    dest_only_int_term = self.fmt.format(TERM_TEMPLATE,
                                         dest_interface='wan2',
                                         remove_fields=('src_interface',))
    both_interfaces_term = self.fmt.format(TERM_TEMPLATE,
                                           src_interface='wan1',
                                           dest_interface='wan2',)

    no_interfaces_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + no_interfaces_term,
                           self.naming), EXP_INFO)
    src_only_int_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + src_only_int_term,
                           self.naming), EXP_INFO)
    dest_only_int_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + dest_only_int_term,
                           self.naming), EXP_INFO)
    both_interfaces_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + both_interfaces_term,
                           self.naming), EXP_INFO)

    no_interfaces_sig = 'set srcintf any\n        set dstintf any'
    src_int_only_sig = 'set srcintf wan1\n        set dstintf any'
    dest_int_only_sig = 'set srcintf any\n        set dstintf wan2'
    both_interfaces_sig = 'set srcintf wan1\n        set dstintf wan2'

    self.assertIn(
        no_interfaces_sig, str(no_interfaces_acl),
        '[%s]' % str(no_interfaces_acl))
    self.assertIn(
        src_int_only_sig, str(src_only_int_acl),
        '[%s]' % str(src_only_int_acl))
    self.assertIn(
        dest_int_only_sig, str(dest_only_int_acl),
        '[%s]' % str(dest_only_int_acl))
    self.assertIn(
        both_interfaces_sig, str(both_interfaces_acl),
        '[%s]' % str(both_interfaces_acl))

  def testExpiration(self):
    """
    Tests expiration / schedule object.

    """
    no_expiration_term = self.fmt.format(TERM_TEMPLATE)
    expiration_term = self.fmt.format(
        TERM_TEMPLATE,
        add_fields={'expiration': '2099-12-31', 'comment': '"test expiration"'},
    )

    no_expiration_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + no_expiration_term,
                           self.naming), EXP_INFO)
    expiration_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + expiration_term,
                           self.naming), EXP_INFO)

    no_expiration_sig = 'set schedule always'
    expiration_sig = 'set schedule 2099/12/31_00:00'
    expiration_config_sig = textwrap.dedent("""\
        config firewall schedule onetime
            edit 2099/12/31_00:00
                set end 00:00 2099/12/31
            next
        end
        """)

    self.assertIn(
        no_expiration_sig, str(no_expiration_acl),
        '[%s]' % str(no_expiration_acl))
    self.assertTrue(
        expiration_config_sig in str(expiration_acl)
        and expiration_sig in str(expiration_acl),
        '[%s]' % str(expiration_acl))

  def testEstablished(self):
    """Tests that established terms are skipped."""
    established_term = self.fmt.format(
        TERM_TEMPLATE,
        add_fields={'option': 'established', 'comment': '"test established"'},
    )

    established_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + established_term, self.naming),
        EXP_INFO,
    )

    self.assertNotIn(
        'test established', str(established_acl), '[%s]' % str(established_acl)
    )

  def testApplication_ID(self):
    """
    Tests an application ID being used.

    """
    application_term = textwrap.dedent("""\
        term test-app-id {
          destination-address:: SOME_HOST
          destination-port:: HTTP
          protocol:: tcp
          action:: accept
          fortigate-application-id:: 15816
        }
        """)

    application_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER_1 + application_term,
                           self.naming), EXP_INFO)

    application_sig = 'set application 15816'

    self.assertIn(
        application_sig, str(application_acl),
        '[%s]' % str(application_acl))

  def testLogging(self):
    """
    Tests logger input.

    """
    log_term = self.fmt.format(TERM_TEMPLATE,
                               logging='true')
    no_log_term = self.fmt.format(TERM_TEMPLATE,
                                  remove_fields=('logging',))

    log_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + log_term,
                           self.naming), EXP_INFO)
    no_log_acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + no_log_term,
                           self.naming), EXP_INFO)

    log_sig = 'set logtraffic all'

    self.assertIn(
        log_sig, str(log_acl), '[%s]' % str(log_acl))
    self.assertNotIn(
        log_sig, str(no_log_term), '[%s]' % str(no_log_acl))

  def testDuplicateTermError(self):
    """
    Tests for duplicate term detection.

    """
    term = self.fmt.format(TERM_TEMPLATE, logging='true')
    duplicate_terms = term + term
    parsed_p = policy.ParsePolicy(GOOD_HEADER + duplicate_terms,
                                  self.naming)

    self.assertRaises(fortigate.FortiGateDuplicateTermError,
                      fortigate.Fortigate,
                      parsed_p,
                      EXP_INFO)

  def testPortMap(self):
    """
    Tests port map object.

    """
    port_map = fortigate.FortigatePortMap()
    self.assertEqual('SSH', port_map.get_protocol('tcp', '22'))
    self.assertRaises(fortigate.FortiGatePortDoesNotExistError,
                      port_map.get_protocol,
                      'tcp', 5000)
    self.assertRaises(fortigate.FortiGateValueError,
                      port_map.get_protocol,
                      'bad_proto', 22)

  def testAddressExcludeV6(self):
    """Tests that an IPv6 exclude is subtracted from the IPv6 addresses."""
    hosts = {
        'NET6': [nacaddr.IP('2001:db8::/32')],
        'EXCLUDED6': [nacaddr.IP('2001:db8:4000::/34')],
    }
    self.naming.GetNetAddr.side_effect = lambda host: hosts[host]
    term = textwrap.dedent("""\
        term net6 {
          destination-address:: NET6
          destination-exclude:: EXCLUDED6
          action:: accept
        }
        """)
    parsed_policy = policy.ParsePolicy(GOOD_HEADER + term, self.naming)
    acl = fortigate.Fortigate(parsed_policy, EXP_INFO)
    output = str(acl)
    expected_addrgrp = textwrap.dedent("""\
        config firewall addrgrp6
            edit "net6-dstgrp6"
                set comment ""
                set member "2001:db8::/34" "2001:db8:8000::/33"
            next
        end
        """)
    self.assertIn(expected_addrgrp, output)
    self.assertIn("set dstaddr6 'net6-dstgrp6'\n", output)
    self.assertNotIn('set exclude', output)
    self.assertNotIn('2001:db8:4000::/34', output)

  def testFromZoneToZoneUniqueTermPrefixes(self):
    """Tests that unique-term-prefixes prepends a zone hash digest to term name and caps length at 35."""
    header = textwrap.dedent("""\
        header {
          target:: fortigate from-zone TRUST to-zone UNTRUST unique-term-prefixes
        }
        """)
    term = textwrap.dedent("""\
        term test-zones {
          action:: accept
        }
        """)
    parsed_policy = policy.ParsePolicy(header + term, self.naming)
    acl = fortigate.Fortigate(parsed_policy, EXP_INFO)
    output = str(acl)
    expected_hash = acl.HexDigest('TRUSTUNTRUST', 16)
    self.assertIn(f'set name {expected_hash}-test-zones', output)

  def testFromZoneToZonePreserves24CharTermName(self):
    """Tests that a 24-character term name is preserved without truncation when unique-term-prefixes is used."""
    header = textwrap.dedent("""\
        header {
          target:: fortigate from-zone TRUST to-zone UNTRUST unique-term-prefixes
        }
        """)
    term_name = 'twenty-four-char-term-nm'
    self.assertEqual(len(term_name), 24)
    term = textwrap.dedent(f"""\
        term {term_name} {{
          action:: accept
        }}
        """)
    parsed_policy = policy.ParsePolicy(header + term, self.naming)
    acl = fortigate.Fortigate(parsed_policy, EXP_INFO)
    output = str(acl)
    expected_hash = acl.HexDigest('TRUSTUNTRUST', 10)
    expected_full_name = f'{expected_hash}-{term_name}'
    self.assertEqual(len(expected_full_name), 35)
    self.assertTrue(expected_full_name.endswith(term_name))
    self.assertIn(f'set name {expected_full_name}', output)

  def testUniqueTermPrefixesWithoutZonesRaisesError(self):
    """Tests that unique-term-prefixes without from-zone and to-zone raises FilterError."""
    header = textwrap.dedent("""\
        header {
          target:: fortigate unique-term-prefixes
        }
        """)
    term = textwrap.dedent("""\
        term test-term {
          action:: accept
        }
        """)
    parsed_policy = policy.ParsePolicy(header + term, self.naming)
    with self.assertRaises(fortigate.FilterError):
      _ = str(fortigate.Fortigate(parsed_policy, EXP_INFO))

  def testProtocolNumberServices(self):
    """Tests protocol-number based services are rendered correctly."""
    protocols_to_test = [
        ('hopopt', 0),
        ('igmp', 2),
        ('ipip', 4),
        ('gre', 47),
        ('esp', 50),
        ('ah', 51),
        ('ospf', 89),
    ]
    for proto_name, proto_num in protocols_to_test:
      term = textwrap.dedent(f"""\
          term test-proto-{proto_name} {{
            protocol:: {proto_name}
            action:: accept
          }}
          """)
      parsed_policy = policy.ParsePolicy(GOOD_HEADER + term, self.naming)
      acl = fortigate.Fortigate(parsed_policy, EXP_INFO)
      output = str(acl)

      expected_service_config = textwrap.dedent(f"""\
          config firewall service custom
              edit test-proto-{proto_name}-proto{proto_num}
                  set protocol IP
                  set protocol-number {proto_num}
              next
          """)
      expected_policy_service = (
          f"set service 'test-proto-{proto_name}-proto{proto_num}'"
      )

      self.assertIn(
          expected_service_config,
          output,
          f'Expected service custom block not found for {proto_name} (proto'
          f' {proto_num}) in output:\n{output}',
      )
      self.assertIn(
          expected_policy_service,
          output,
          f'Expected policy service line not found for {proto_name} in'
          f' output:\n{output}',
      )

  def testMultipleProtocolsWithProtocolNumber(self):
    """Tests that multiple protocols render correctly with protocol numbers."""
    term = textwrap.dedent("""\
        term test-multi-proto {
          protocol:: hopopt esp
          action:: accept
        }
        """)
    parsed_policy = policy.ParsePolicy(GOOD_HEADER + term, self.naming)
    acl = fortigate.Fortigate(parsed_policy, EXP_INFO)
    output = str(acl)

    self.assertIn('edit test-multi-proto-proto0', output)
    self.assertIn('edit test-multi-proto-proto50', output)
    self.assertIn(
        "set service 'test-multi-proto-proto0' 'test-multi-proto-proto50'",
        output,
    )

  def testCommentSanitization(self):
    """Tests that double quotes are sanitized and multiline strings preserved."""
    term = textwrap.dedent("""\
        term test-comment-sanitization {
          protocol:: tcp
          action:: accept
          comment:: "Line 1 of comment
Line 2 with multiline"
        }
        """)
    parsed_policy = policy.ParsePolicy(GOOD_HEADER + term, self.naming)
    parsed_policy.filters[0][1][0].comment.append('Line 3 with "quotes"')
    acl = fortigate.Fortigate(parsed_policy, EXP_INFO)
    output = str(acl)

    expected_comment_line = (
        'set comments "Line 1 of comment\n'
        'Line 2 with multiline '
        'Line 3 with \'quotes\'"'
    )
    self.assertIn(expected_comment_line, output)

  def testAddressWithComment(self):
    """Tests address object with comment."""
    self.naming.GetNetAddr.side_effect = lambda host: [
        nacaddr.IP('10.0.0.0/8', comment='internal network')
    ]
    term = self.fmt.format(
        TERM_TEMPLATE, src_addr='SOME_HOST', remove_fields=('dest_addr',)
    )
    acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + term, self.naming), EXP_INFO
    )
    expected_addr_config = textwrap.dedent("""\
        config firewall address
            edit "10.0.0.0/8"
                set comment "(internal network)"
                set subnet 10.0.0.0 255.0.0.0
            next
        end""")
    self.assertIn(expected_addr_config, str(acl))

  def testAddressSubnetUsesNetmask(self):
    """Tests that IPv4 address objects are rendered as address and netmask."""
    self.naming.GetNetAddr.side_effect = lambda host: [
        nacaddr.IP('10.1.2.64/26'),
        nacaddr.IP('10.1.3.4/32'),
        nacaddr.IP('172.16.0.0/12'),
    ]
    term = self.fmt.format(
        TERM_TEMPLATE, src_addr='SOME_HOST', remove_fields=('dest_addr',)
    )
    acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + term, self.naming), EXP_INFO
    )
    expected_addr_config = textwrap.dedent("""\
        config firewall address
            edit "10.1.2.64/26"
                set comment ""
                set subnet 10.1.2.64 255.255.255.192
            next
            edit "10.1.3.4/32"
                set comment ""
                set subnet 10.1.3.4 255.255.255.255
            next
            edit "172.16.0.0/12"
                set comment ""
                set subnet 172.16.0.0 255.240.0.0
            next
        end""")
    self.assertIn(expected_addr_config, str(acl))

  def testServicesAndGroupsWithDefaultComment(self):
    """Tests services and service groups when _DEFAULT_COMMENT is set."""
    with mock.patch.object(fortigate, '_DEFAULT_COMMENT', 'default-comment'):
      term = self.fmt.format(
          TERM_TEMPLATE,
          protocol='icmp',
          add_fields={'icmp-type': 'echo-request echo-reply'},
          remove_fields=('src_addr', 'dest_addr', 'dest_port', 'src_port'),
      )
      acl = fortigate.Fortigate(
          policy.ParsePolicy(GOOD_HEADER + term, self.naming), EXP_INFO
      )
      output = str(acl)
      self.assertIn('config firewall service group', output)
      self.assertIn('set comment "default-comment"', output)

  def testIcmpWithoutIcmpTypesMatchesAllIcmp(self):
    """Tests that icmp without icmp types gets the service ALL_ICMP."""
    term = textwrap.dedent("""\
        term all-icmp {
          protocol:: icmp
          action:: accept
        }
        """)
    self.assertIn("set service 'ALL_ICMP'\n", self._render(term))

  def testIcmpv6WithoutIcmpTypesMatchesAllIcmp6(self):
    """Tests that icmpv6 without icmp types gets the service ALL_ICMP6."""
    term = textwrap.dedent("""\
        term all-icmpv6 {
          protocol:: icmpv6
          action:: accept
        }
        """)
    self.assertIn("set service 'ALL_ICMP6'\n", self._render(term))

  def testIcmpWithoutIcmpTypesIsKeptWithOtherProtocols(self):
    """Tests that icmp without icmp types is not dropped next to tcp."""
    term = textwrap.dedent("""\
        term icmp-and-tcp {
          protocol:: icmp tcp
          action:: accept
        }
        """)
    self.assertIn("set service 'ALL_ICMP' 'ALL_TCP'\n", self._render(term))

  def testFromIdSequential(self):
    """Tests that explicit from-id increments sequentially across multiple terms."""
    terms = textwrap.dedent("""\
        term term-1 {
          protocol:: tcp
          action:: accept
        }
        term term-2 {
          protocol:: udp
          action:: accept
        }
        """)
    acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + terms, self.naming), EXP_INFO
    )
    output = str(acl)
    self.assertIn('    edit 2\n        set name term-1', output)
    self.assertIn('    edit 3\n        set name term-2', output)

  def testDefaultFromIdAutoAssign(self):
    """Tests that omitting from-id renders edit 0 for every term (auto-assign)."""
    terms = textwrap.dedent("""\
        term term-1 {
          protocol:: tcp
          action:: accept
        }
        term term-2 {
          protocol:: udp
          action:: accept
        }
        """)
    acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER_1 + terms, self.naming), EXP_INFO
    )
    output = str(acl)
    self.assertIn('    edit 0\n        set name term-1', output)
    self.assertIn('    edit 0\n        set name term-2', output)
    self.assertNotIn('    edit 1\n', output)

  def testUniqueTermPrefixesDerivesUniquePolicyIds(self):
    """Tests that unique-term-prefixes derives deterministic non-zero policy IDs."""
    header_a = textwrap.dedent("""\
        header {
          target:: fortigate from-zone TRUST to-zone UNTRUST unique-term-prefixes
        }
        """)
    header_b = textwrap.dedent("""\
        header {
          target:: fortigate from-zone UNTRUST to-zone TRUST unique-term-prefixes
        }
        """)
    terms = textwrap.dedent("""\
        term term-1 {
          protocol:: tcp
          action:: accept
        }
        term term-2 {
          protocol:: udp
          action:: accept
        }
        """)
    acl_a1 = fortigate.Fortigate(
        policy.ParsePolicy(header_a + terms, self.naming), EXP_INFO
    )
    acl_a2 = fortigate.Fortigate(
        policy.ParsePolicy(header_a + terms, self.naming), EXP_INFO
    )
    acl_b = fortigate.Fortigate(
        policy.ParsePolicy(header_b + terms, self.naming), EXP_INFO
    )

    edit_id_pattern = re.compile(r'^\s+edit (\d+)$', re.M)
    ids_a1 = [int(x) for x in edit_id_pattern.findall(str(acl_a1))]
    ids_a2 = [int(x) for x in edit_id_pattern.findall(str(acl_a2))]
    ids_b = [int(x) for x in edit_id_pattern.findall(str(acl_b))]

    self.assertEqual(ids_a1, ids_a2)
    self.assertEqual(ids_a1, [ids_a1[0], ids_a1[0] + 1])
    self.assertEqual(ids_b, [ids_b[0], ids_b[0] + 1])
    self.assertGreater(ids_a1[0], 0)
    self.assertGreater(ids_b[0], 0)
    self.assertTrue(set(ids_a1).isdisjoint(set(ids_b)))

  def testFromIdWithNgfwModeAndZones(self):
    """Tests from-id with ngfw-mode, zones, and unique-term-prefixes."""
    header = textwrap.dedent("""\
        header {
          target:: fortigate from-zone TRUST to-zone UNTRUST unique-term-prefixes from-id 100 ngfw-mode profile-based
        }
        """)
    terms = textwrap.dedent("""\
        term term-1 {
          protocol:: tcp
          action:: accept
        }
        term term-2 {
          protocol:: udp
          action:: accept
        }
        """)
    acl = fortigate.Fortigate(
        policy.ParsePolicy(header + terms, self.naming), EXP_INFO
    )
    output = str(acl)
    self.assertIn('    edit 100\n', output)
    self.assertIn('    edit 101\n', output)

  def testPolicyIdsUnchangedByPolicyTranslatedMidway(self):
    """Tests that translating another policy midway keeps this policy's IDs.

    Several policies can be translated at the same time in one process, so
    another policy can be translated while this one is between two terms.
    """
    terms = textwrap.dedent("""\
        term term-1 {
          protocol:: tcp
          action:: accept
        }
        term term-2 {
          protocol:: udp
          action:: accept
        }
        """)
    other_policy = policy.ParsePolicy(
        textwrap.dedent("""\
            header {
              target:: fortigate from-id 500
            }
            term other-term {
              protocol:: tcp
              action:: accept
            }
            """),
        self.naming,
    )
    init_term = fortigate.Term.__init__

    def init_term_then_translate_other_policy_after_term_1(
        fortigate_term, policy_term, *args, **kwargs
    ):
      init_term(fortigate_term, policy_term, *args, **kwargs)
      if policy_term.name == 'term-1':
        fortigate.Fortigate(other_policy, EXP_INFO)

    with mock.patch.object(
        fortigate.Term,
        '__init__',
        init_term_then_translate_other_policy_after_term_1,
    ):
      acl = fortigate.Fortigate(
          policy.ParsePolicy(GOOD_HEADER + terms, self.naming), EXP_INFO
      )
    output = str(acl)
    self.assertIn('    edit 2\n        set name term-1', output)
    self.assertIn('    edit 3\n        set name term-2', output)

  def testHashPolicyIdsGives31BitHashFromPolicyName(self):
    """Tests that hash-policy-ids derives a 31-bit numeric ID from term name."""
    terms = textwrap.dedent("""\
        term allow-dns {
          protocol:: udp
          action:: accept
        }
        term deny-the-rest {
          action:: deny
        }
        """)
    output = self._render_target('fortigate hash-policy-ids', terms)
    self.assertIn('    edit 161867556\n        set name allow-dns\n', output)
    self.assertIn(
        '    edit 1742283904\n        set name deny-the-rest\n', output
    )

  def testHashPolicyIdsKeepsIdWhenEarlierTermIsRemoved(self):
    """Tests that a policy keeps its hashed ID when an earlier term goes."""
    allow_dns = textwrap.dedent("""\
        term allow-dns {
          protocol:: udp
          action:: accept
        }
        """)
    deny_the_rest = textwrap.dedent("""\
        term deny-the-rest {
          action:: deny
        }
        """)
    target = 'fortigate hash-policy-ids'
    expected = '    edit 1742283904\n        set name deny-the-rest\n'
    self.assertIn(
        expected, self._render_target(target, allow_dns + deny_the_rest)
    )
    self.assertIn(expected, self._render_target(target, deny_the_rest))

  def testHashPolicyIdsWithUniqueTermPrefixesHashesPrefixedName(self):
    """Tests that hash-policy-ids hashes the rendered policy name."""
    policy_text = textwrap.dedent("""\
        header {
          target:: fortigate from-zone TRUST to-zone UNTRUST unique-term-prefixes hash-policy-ids
        }
        term allow-dns {
          protocol:: udp
          action:: accept
        }
        header {
          target:: fortigate from-zone UNTRUST to-zone TRUST unique-term-prefixes hash-policy-ids
        }
        term allow-dns {
          protocol:: udp
          action:: accept
        }
        """)
    output = str(
        fortigate.Fortigate(
            policy.ParsePolicy(policy_text, self.naming), EXP_INFO
        )
    )
    self.assertIn(
        '    edit 178398304\n        set name db0fa77c1bf4b093-allow-dns\n',
        output,
    )
    self.assertIn(
        '    edit 1915408177\n        set name a695aeb2665eb59a-allow-dns\n',
        output,
    )

  def testPolicyIdPrefixSetsTop11BitsOfHashedIds(self):
    """Tests that policy-id-prefix masks the top 11 bits of hashed IDs."""
    terms = textwrap.dedent("""\
        term allow-dns {
          protocol:: udp
          action:: accept
        }
        term deny-the-rest {
          action:: deny
        }
        """)
    output = self._render_target(
        'fortigate hash-policy-ids policy-id-prefix 125', terms
    )
    # 125 << 20 = 131072000 (0x07d00000); low 20 bits match hash-policy-ids.
    self.assertIn('    edit 131458852\n        set name allow-dns\n', output)
    self.assertIn(
        '    edit 131671168\n        set name deny-the-rest\n', output
    )

  def testPolicyIdPrefixSetsTop11BitsOfIncrementalIds(self):
    """Tests that policy-id-prefix works with incremental IDs from host 1."""
    terms = textwrap.dedent("""\
        term allow-dns {
          protocol:: udp
          action:: accept
        }
        term deny-the-rest {
          action:: deny
        }
        """)
    output = self._render_target('fortigate policy-id-prefix 125', terms)
    self.assertIn('    edit 131072001\n        set name allow-dns\n', output)
    self.assertIn(
        '    edit 131072002\n        set name deny-the-rest\n', output
    )

  def testPolicyIdPrefixWithFromIdCountsFromGivenHostId(self):
    """Tests that policy-id-prefix combines with from-id as the host start."""
    terms = textwrap.dedent("""\
        term allow-dns {
          protocol:: udp
          action:: accept
        }
        term deny-the-rest {
          action:: deny
        }
        """)
    output = self._render_target(
        'fortigate policy-id-prefix 125 from-id 10', terms
    )
    self.assertIn('    edit 131072010\n        set name allow-dns\n', output)
    self.assertIn(
        '    edit 131072011\n        set name deny-the-rest\n', output
    )

  def testPolicyIdPrefixIncrementalOverflowRaises(self):
    """Tests that exceeding the 20-bit host range raises an error."""
    terms = textwrap.dedent("""\
        term allow-dns {
          protocol:: udp
          action:: accept
        }
        term deny-the-rest {
          action:: deny
        }
        """)
    with self.assertRaisesRegex(
        fortigate.FortiGateValueError, 'exceeds the 20-bit host range'
    ):
      self._render_target(
          'fortigate policy-id-prefix 125 from-id 1048575', terms
      )

  def testPolicyIdPrefixWithUniqueTermPrefixesOverridesZoneHashBlock(self):
    """Tests that policy-id-prefix replaces unique-term-prefixes' block IDs."""
    terms = textwrap.dedent("""\
        term allow-dns {
          protocol:: udp
          action:: accept
        }
        term deny-the-rest {
          action:: deny
        }
        """)
    output = self._render_target(
        'fortigate from-zone TRUST to-zone UNTRUST unique-term-prefixes '
        'policy-id-prefix 125',
        terms,
    )
    self.assertIn(
        '    edit 131072001\n        set name db0fa77c1bf4b093-allow-dns\n',
        output,
    )
    self.assertIn(
        '    edit 131072002\n'
        '        set name db0fa77c1bf4b093-deny-the-rest\n',
        output,
    )

  def testUniqueTermPrefixesWithoutPolicyIdPrefixCountsFromZoneHash(self):
    """Tests that unique-term-prefixes counts from the zone hash by default."""
    terms = textwrap.dedent("""\
        term allow-dns {
          protocol:: udp
          action:: accept
        }
        term deny-the-rest {
          action:: deny
        }
        """)
    output = self._render_target(
        'fortigate from-zone TRUST to-zone UNTRUST unique-term-prefixes',
        terms,
    )
    self.assertIn(
        '    edit 362210000\n        set name db0fa77c1bf4b093-allow-dns\n',
        output,
    )
    self.assertIn(
        '    edit 362210001\n'
        '        set name db0fa77c1bf4b093-deny-the-rest\n',
        output,
    )

  def testTermsWithSame20BitHashUnderSamePrefixRaise(self):
    """Tests two terms whose hashes share the same low 20 bits, 0xcaa26."""
    terms = textwrap.dedent("""\
        term term-524 {
          protocol:: tcp
          action:: accept
        }
        term term-560 {
          protocol:: udp
          action:: accept
        }
        """)
    with self.assertRaisesRegex(
        fortigate.FortiGateDuplicatePolicyIdError,
        'term-524 and term-560 get the same policy ID, 131901990',
    ):
      self._render_target(
          'fortigate hash-policy-ids policy-id-prefix 125', terms
      )

  def _render_two_filters(self, first_target, second_target):
    """Renders allow-dns under first_target, allow-web under second_target."""
    policy_text = textwrap.dedent(f"""\
        header {{
          target:: {first_target}
        }}
        term allow-dns {{
          protocol:: udp
          action:: accept
        }}
        header {{
          target:: {second_target}
        }}
        term allow-web {{
          protocol:: tcp
          action:: accept
        }}
        """)
    return str(
        fortigate.Fortigate(
            policy.ParsePolicy(policy_text, self.naming), EXP_INFO
        )
    )

  def testFiltersWithSamePrefixAndIncrementalIdsRaise(self):
    """Tests that two incremental filters cannot share a policy-id-prefix."""
    with self.assertRaisesRegex(
        fortigate.FortiGateDuplicatePolicyIdError,
        r'allow-dns and allow-web get the same policy ID, 131072001\.',
    ):
      self._render_two_filters(
          'fortigate policy-id-prefix 125', 'fortigate policy-id-prefix 125'
      )

  def testFiltersWithSameFromIdRaise(self):
    """Tests that two filters cannot count up over the same policy IDs."""
    with self.assertRaisesRegex(
        fortigate.FortiGateDuplicatePolicyIdError,
        r'allow-dns and allow-web get the same policy ID, 2\.',
    ):
      self._render_two_filters('fortigate from-id 2', 'fortigate from-id 2')

  def testFromIdEqualToHashedPrefixedIdRaises(self):
    """Tests a from-id colliding with a hashed prefixed ID in another filter.

    With hash-policy-ids and policy-id-prefix 1, allow-dns gets ID 1435428.
    """
    with self.assertRaisesRegex(
        fortigate.FortiGateDuplicatePolicyIdError,
        r'allow-dns and allow-web get the same policy ID, 1435428\.',
    ):
      self._render_two_filters(
          'fortigate hash-policy-ids policy-id-prefix 1',
          'fortigate from-id 1435428',
      )

  def testFiltersWithoutFromIdBothHavePolicyIdZero(self):
    """Tests that ID 0, which the FortiGate replaces, can be in two filters."""
    output = self._render_two_filters(
        'fortigate ngfw-mode profile-based',
        'fortigate ngfw-mode profile-based',
    )
    self.assertIn('    edit 0\n        set name allow-dns\n', output)
    self.assertIn('    edit 0\n        set name allow-web\n', output)

  def testHashPolicyIdsWithFromIdRaises(self):
    """Tests that a filter cannot combine from-id with hash-policy-ids."""
    term = self.fmt.format(TERM_TEMPLATE)
    with self.assertRaisesRegex(
        fortigate.FilterError, 'from-id or hash-policy-ids, not both'
    ):
      self._render_target('fortigate from-id 2 hash-policy-ids', term)

  def testFromIdExceedingHostBitsWithPolicyIdPrefixRaises(self):
    """Tests that from-id with policy-id-prefix must fit in 20 host bits."""
    term = self.fmt.format(TERM_TEMPLATE)
    with self.assertRaisesRegex(
        fortigate.FilterError, 'from-id with policy-id-prefix must be at most'
    ):
      self._render_target(
          'fortigate from-id 1048576 policy-id-prefix 125', term
      )

  def testBadPolicyIdPrefixRaises(self):
    """Tests that the prefix must be a whole number from 1 to 2047."""
    term = self.fmt.format(TERM_TEMPLATE)
    # '\u00b2' (superscript two) is a digit to str.isdigit() but not to int().
    for value in ('0', '2048', 'many', '\u00b2'):
      with self.subTest(value=value):
        with self.assertRaisesRegex(fortigate.FilterError, 'policy-id-prefix'):
          self._render_target(f'fortigate policy-id-prefix {value}', term)

  def testLargestPolicyIdPrefix(self):
    """Tests hashed and incremental IDs with the largest prefix, 2047."""
    term = textwrap.dedent("""\
        term allow-dns {
          protocol:: udp
          action:: accept
        }
        """)
    self.assertIn(
        '    edit 2146821924\n        set name allow-dns\n',
        self._render_target(
            'fortigate hash-policy-ids policy-id-prefix 2047', term
        ),
    )
    self.assertIn(
        '    edit 2146435073\n        set name allow-dns\n',
        self._render_target('fortigate policy-id-prefix 2047', term),
    )

  def testDuplicateFilterArguments(self):
    """Tests duplicate filter keys or incomplete zones raise FilterError."""
    term = self.fmt.format(TERM_TEMPLATE)
    for target_line in (
        'target:: fortigate from-id 100 from-id 200',
        'target:: fortigate from-zone TRUST',
        'target:: fortigate to-zone UNTRUST',
    ):
      header = f'header {{\n  {target_line}\n}}\n'
      with self.subTest(target_line=target_line):
        self.assertRaises(
            fortigate.FilterError,
            fortigate.Fortigate,
            policy.ParsePolicy(header + term, self.naming),
            EXP_INFO,
        )

  def testMoreThanOneAddressFamilyRaisesFilterError(self):
    """Tests that a filter takes at most one of inet, inet6 and mixed."""
    term = self.fmt.format(TERM_TEMPLATE)
    header = textwrap.dedent("""\
        header {
          target:: fortigate ngfw-mode profile-based inet mixed
        }
        """)
    self.assertRaisesRegex(
        fortigate.FilterError,
        'at most one address family',
        fortigate.Fortigate,
        policy.ParsePolicy(header + term, self.naming),
        EXP_INFO,
    )

  def testZonesScopeSrcintfAndDstintf(self):
    """Tests that from-zone and to-zone set srcintf and dstintf."""
    header = textwrap.dedent("""\
        header {
          target:: fortigate from-zone CORP2ALL to-zone EXTERNAL
        }
        """)
    terms = textwrap.dedent("""\
        term zone-scoped {
          protocol:: tcp
          action:: accept
        }
        term term-override {
          source-interface:: port1
          destination-interface:: port2
          protocol:: tcp
          action:: accept
        }
        """)
    acl = fortigate.Fortigate(
        policy.ParsePolicy(header + terms, self.naming), EXP_INFO
    )
    output = str(acl)
    expected_zone_scoped = textwrap.indent(
        textwrap.dedent("""\
            set name zone-scoped
            set comments ""
            set srcintf CORP2ALL
            set dstintf EXTERNAL
            """),
        ' ' * 8,
    )
    expected_term_override = textwrap.indent(
        textwrap.dedent("""\
            set name term-override
            set comments ""
            set srcintf port1
            set dstintf port2
            """),
        ' ' * 8,
    )
    self.assertIn(expected_zone_scoped, output)
    self.assertIn(expected_term_override, output)

  def _render_with_maximum(self, terms, maximum):
    """Renders terms with maximum-address-group-members set to maximum."""
    header = textwrap.dedent(f"""\
        header {{
          target:: fortigate from-id 2 maximum-address-group-members {maximum}
        }}
        """)
    return str(
        fortigate.Fortigate(
            policy.ParsePolicy(header + terms, self.naming), EXP_INFO
        )
    )

  def testAddressGroupOverMaximumIsSplit(self):
    """Tests that a group over the maximum becomes several groups."""
    self.naming.GetNetAddr.side_effect = lambda host: [
        nacaddr.IP('10.0.0.0/24'),
        nacaddr.IP('10.0.2.0/24'),
        nacaddr.IP('10.0.4.0/24'),
    ]
    term = textwrap.dedent("""\
        term big {
          source-address:: BIG
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render_with_maximum(term, 2)
    expected_addrgrps = textwrap.dedent("""\
        config firewall addrgrp
            edit "big-srcgrp-1"
                set comment ""
                set member "10.0.0.0/24" "10.0.2.0/24"
            next
            edit "big-srcgrp-2"
                set comment ""
                set member "10.0.4.0/24"
            next
        end
        """)
    self.assertIn(expected_addrgrps, output)
    self.assertIn("set srcaddr 'big-srcgrp-1' 'big-srcgrp-2'\n", output)
    self.assertNotIn('"big-srcgrp"', output)

  def testAddressGroupAtMaximumIsNotSplit(self):
    """Tests that a group with exactly the maximum stays one group."""
    self.naming.GetNetAddr.side_effect = lambda host: [
        nacaddr.IP('10.0.0.0/24'),
        nacaddr.IP('10.0.2.0/24'),
    ]
    term = textwrap.dedent("""\
        term two {
          source-address:: TWO
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render_with_maximum(term, 2)
    self.assertIn('set member "10.0.0.0/24" "10.0.2.0/24"\n', output)
    self.assertIn("set srcaddr 'two-srcgrp'\n", output)
    self.assertNotIn('two-srcgrp-1', output)

  def testAddressGroupIsNotSplitWithoutMaximum(self):
    """Tests that without the option a group keeps all of its members."""
    self.naming.GetNetAddr.side_effect = lambda host: [
        nacaddr.IP('10.0.0.0/24'),
        nacaddr.IP('10.0.2.0/24'),
        nacaddr.IP('10.0.4.0/24'),
    ]
    term = textwrap.dedent("""\
        term big {
          source-address:: BIG
          protocol:: tcp
          action:: accept
        }
        """)
    acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + term, self.naming), EXP_INFO
    )
    output = str(acl)
    self.assertIn(
        'set member "10.0.0.0/24" "10.0.2.0/24" "10.0.4.0/24"\n', output
    )
    self.assertIn("set srcaddr 'big-srcgrp'\n", output)
    self.assertNotIn('big-srcgrp-1', output)

  def testIPv6AddressGroupOverMaximumIsSplit(self):
    """Tests that an IPv6 group over the maximum is split the same way."""
    hosts = {
        'BIG6': [
            nacaddr.IP('2001:db8:0::/48'),
            nacaddr.IP('2001:db8:2::/48'),
            nacaddr.IP('2001:db8:4::/48'),
        ],
        'DST6': [nacaddr.IP('2001:db8:ff::/48')],
    }
    self.naming.GetNetAddr.side_effect = lambda host: hosts[host]
    term = textwrap.dedent("""\
        term big6 {
          source-address:: BIG6
          destination-address:: DST6
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render_with_maximum(term, 2)
    expected_addrgrps = textwrap.dedent("""\
        config firewall addrgrp6
            edit "big6-srcgrp6-1"
                set comment ""
                set member "2001:db8::/48" "2001:db8:2::/48"
            next
            edit "big6-srcgrp6-2"
                set comment ""
                set member "2001:db8:4::/48"
            next
        end
        """)
    self.assertIn(expected_addrgrps, output)
    self.assertIn("set srcaddr6 'big6-srcgrp6-1' 'big6-srcgrp6-2'\n", output)

  def testAddressesLeftAfterExcludesOverMaximumAreSplit(self):
    """Tests that the maximum counts the addresses left after the excludes."""
    hosts = {
        'NET': [nacaddr.IP('10.0.0.0/24')],
        'EXCLUDED': [nacaddr.IP('10.0.0.32/27')],
    }
    self.naming.GetNetAddr.side_effect = lambda host: hosts[host]
    term = textwrap.dedent("""\
        term net {
          source-address:: NET
          source-exclude:: EXCLUDED
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render_with_maximum(term, 2)
    expected_addrgrps = textwrap.dedent("""\
        config firewall addrgrp
            edit "net-srcgrp-1"
                set comment ""
                set member "10.0.0.0/27" "10.0.0.64/26"
            next
            edit "net-srcgrp-2"
                set comment ""
                set member "10.0.0.128/25"
            next
        end
        """)
    self.assertIn(expected_addrgrps, output)
    self.assertIn("set srcaddr 'net-srcgrp-1' 'net-srcgrp-2'\n", output)

  def testMoreExcludesThanMaximumAreSubtracted(self):
    """Tests that the maximum does not limit the number of excludes.

    The excludes are subtracted, so they are not members of a group. 9
    addresses are left here, which makes 5 groups.
    """
    hosts = {
        'WIDE': [nacaddr.IP('10.0.0.0/16')],
        'EXCLUDED': [
            nacaddr.IP('10.0.1.0/24'),
            nacaddr.IP('10.0.3.0/24'),
            nacaddr.IP('10.0.5.0/24'),
        ],
    }
    self.naming.GetNetAddr.side_effect = lambda host: hosts[host]
    term = textwrap.dedent("""\
        term wide {
          source-address:: WIDE
          source-exclude:: EXCLUDED
          protocol:: tcp
          action:: accept
        }
        """)
    self.assertIn(
        "set srcaddr 'wide-srcgrp-1' 'wide-srcgrp-2' 'wide-srcgrp-3' "
        "'wide-srcgrp-4' 'wide-srcgrp-5'\n",
        self._render_with_maximum(term, 2))

  def testBadMaximumAddressGroupMembersRaises(self):
    """Tests that the maximum must be a whole number of 1 or more."""
    term = self.fmt.format(TERM_TEMPLATE)
    # '\u00b2' (superscript two) is a digit to str.isdigit() but not to int().
    for value in ('0', 'many', '\u00b2'):
      with self.subTest(value=value):
        with self.assertRaisesRegex(
            fortigate.FilterError, 'maximum-address-group-members'
        ):
          self._render_with_maximum(term, value)

  def testNoAddressesIsAll(self):
    """Tests that a side with no addresses is 'all'."""
    container = fortigate.ObjectsContainer()
    self.assertEqual(
        container.generate_address_or_addrgrp('t-srcgrp', [], 4, 2),
        ['all'],
    )

  def _render(self, terms, optimize=True):
    """Renders terms under GOOD_HEADER and returns the configuration."""
    acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + terms, self.naming, optimize),
        EXP_INFO,
    )
    return str(acl)

  def testUnrestrictedTermMatchesBothFamilies(self):
    """Tests that a term with no addresses gets 'all' for IPv4 and IPv6."""
    term = textwrap.dedent("""\
        term unrestricted {
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set srcintf any
            set dstintf any
            set dstaddr 'all'
            set dstaddr6 'all'
            set srcaddr 'all'
            set srcaddr6 'all'
            set action accept
            """),
        ' ' * 8,
    )
    self.assertIn(expected, self._render(term))

  def testAddressesRenderedPerFamily(self):
    """Tests that source and destination get objects in each family."""
    term = textwrap.dedent("""\
        term dual-stack {
          source-address:: SOME_HOST SOME_HOST6
          destination-address:: SOME_HOST2 SOME_HOST6
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr '20.0.0.0/8'
            set dstaddr6 'fec0::/10'
            set srcaddr '10.0.0.0/8'
            set srcaddr6 'fec0::/10'
            set action accept
            """),
        ' ' * 8,
    )
    self.assertIn(expected, self._render(term))

  def testNoSourceAddressesAndIPv4OnlyDestination(self):
    """Tests that only IPv4 is rendered for an IPv4-only destination."""
    term = textwrap.dedent("""\
        term any-to-v4 {
          destination-address:: SOME_HOST
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr '10.0.0.0/8'
            set srcaddr 'all'
            set action accept
            """),
        ' ' * 8,
    )
    output = self._render(term)
    self.assertIn(expected, output)
    self.assertNotIn('addr6', output)

  def testNoSourceAddressesAndIPv6OnlyDestination(self):
    """Tests that only IPv6 is rendered for an IPv6-only destination."""
    term = textwrap.dedent("""\
        term any-to-v6 {
          destination-address:: SOME_HOST6
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr6 'fec0::/10'
            set srcaddr6 'all'
            set action accept
            """),
        ' ' * 8,
    )
    output = self._render(term)
    self.assertIn(expected, output)
    self.assertNotIn("set dstaddr '", output)
    self.assertNotIn("set srcaddr '", output)

  def testFamilyMissingFromDestinationIsNotRendered(self):
    """Tests that a family the destination lacks is not rendered."""
    term = textwrap.dedent("""\
        term dual-to-v4 {
          source-address:: SOME_HOST SOME_HOST6
          destination-address:: SOME_HOST2
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr '20.0.0.0/8'
            set srcaddr '10.0.0.0/8'
            set action accept
            """),
        ' ' * 8,
    )
    output = self._render(term)
    self.assertIn(expected, output)
    # Neither the policy nor the address objects mention the dropped family.
    self.assertNotIn('addr6', output)
    self.assertNotIn('fec0::/10', output)

  def testExcludeIsSubtractedFromAddresses(self):
    """Tests that an address group holds the addresses left after excludes.

    FortiOS refuses to change an address group with "set exclude enable" while
    a policy uses it, so the group must not exclude addresses itself.
    """
    hosts = {
        'TWO': [nacaddr.IP('10.0.0.0/24'), nacaddr.IP('10.0.2.0/24')],
        'EXCLUDED': [nacaddr.IP('10.0.2.128/25')],
    }
    self.naming.GetNetAddr.side_effect = lambda host: hosts[host]
    term = textwrap.dedent("""\
        term two {
          source-address:: TWO
          source-exclude:: EXCLUDED
          protocol:: tcp
          action:: accept
        }
        """)
    expected_objects = textwrap.dedent("""\
        config firewall address
            edit "10.0.0.0/24"
                set comment ""
                set subnet 10.0.0.0 255.255.255.0
            next
            edit "10.0.2.0/25"
                set comment ""
                set subnet 10.0.2.0 255.255.255.128
            next
        end

        config firewall addrgrp
            edit "two-srcgrp"
                set comment ""
                set member "10.0.0.0/24" "10.0.2.0/25"
            next
        end
        """)
    output = self._render(term)
    self.assertIn(expected_objects, output)
    self.assertIn("set srcaddr 'two-srcgrp'\n", output)
    self.assertNotIn('set exclude', output)

  def testExcludeIsSubtractedFromAddressInsideAnotherAddress(self):
    """Tests an exclude that covers an address inside another address.

    10.0.0.0/10 is inside the exclude, so none of it is left, although the
    policy parser keeps it apart from 10.0.0.0/8 because of the exclude.
    """
    hosts = {
        'NETS': [nacaddr.IP('10.0.0.0/8'), nacaddr.IP('10.0.0.0/10')],
        'EXCLUDED': [nacaddr.IP('10.0.0.0/9')],
    }
    self.naming.GetNetAddr.side_effect = lambda host: hosts[host]
    term = textwrap.dedent("""\
        term nets {
          source-address:: NETS
          source-exclude:: EXCLUDED
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render(term)
    self.assertIn("set srcaddr '10.128.0.0/9'\n", output)
    self.assertNotIn('10.0.0.0/10', output)

  def testAddressLeftOfTwoAddressesIsRenderedOnce(self):
    """Tests that an address left of two of the addresses is a member once.

    10.32.0.0/11 is left of both 10.0.0.0/8 and 10.0.0.0/10.
    """
    hosts = {
        'NETS': [nacaddr.IP('10.0.0.0/8'), nacaddr.IP('10.0.0.0/10')],
        'EXCLUDED': [nacaddr.IP('10.0.0.0/11')],
    }
    self.naming.GetNetAddr.side_effect = lambda host: hosts[host]
    term = textwrap.dedent("""\
        term nets {
          source-address:: NETS
          source-exclude:: EXCLUDED
          protocol:: tcp
          action:: accept
        }
        """)
    expected_addrgrp = textwrap.dedent("""\
        config firewall addrgrp
            edit "nets-srcgrp"
                set comment ""
                set member "10.32.0.0/11" "10.64.0.0/10" "10.128.0.0/9"
            next
        end
        """)
    # Keep both addresses: the policy parser would merge them otherwise.
    self.assertIn(expected_addrgrp, self._render(term, optimize=False))

  def testExcludeLeavingOneAddressNeedsNoAddressGroup(self):
    """Tests that one address left after excludes is used without a group."""
    hosts = {
        'NET': [nacaddr.IP('10.0.0.0/24')],
        'EXCLUDED': [nacaddr.IP('10.0.0.128/25')],
    }
    self.naming.GetNetAddr.side_effect = lambda host: hosts[host]
    term = textwrap.dedent("""\
        term net {
          source-address:: NET
          source-exclude:: EXCLUDED
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render(term)
    self.assertIn("set srcaddr '10.0.0.0/25'\n", output)
    self.assertNotIn('config firewall addrgrp', output)

  def testExcludeOutsideAddressesChangesNothing(self):
    """Tests that an exclude outside the addresses leaves them as they are."""
    hosts = {
        'TWO': [nacaddr.IP('10.0.0.0/24'), nacaddr.IP('10.0.2.0/24')],
        'ELSEWHERE': [nacaddr.IP('192.168.0.0/24')],
    }
    self.naming.GetNetAddr.side_effect = lambda host: hosts[host]
    term = textwrap.dedent("""\
        term two {
          source-address:: TWO
          source-exclude:: ELSEWHERE
          protocol:: tcp
          action:: accept
        }
        """)
    expected_addrgrp = textwrap.dedent("""\
        config firewall addrgrp
            edit "two-srcgrp"
                set comment ""
                set member "10.0.0.0/24" "10.0.2.0/24"
            next
        end
        """)
    output = self._render(term)
    self.assertIn(expected_addrgrp, output)
    self.assertNotIn('192.168.0.0', output)

  def testSourceExcludeWithoutSourceAddresses(self):
    """Tests a source exclude without source addresses.

    The excluded family becomes an address group of every address of that
    family that is left after the exclude; the other family stays 'all'.
    """
    self.naming.GetNetAddr.side_effect = lambda host: [
        nacaddr.IP('64.0.0.0/2')
    ]
    term = textwrap.dedent("""\
        term any-but-quarter {
          source-exclude:: QUARTER
          protocol:: tcp
          action:: accept
        }
        """)
    expected_addrgrp = textwrap.dedent("""\
        config firewall addrgrp
            edit "any-but-quarter-srcgrp"
                set comment ""
                set member "0.0.0.0/2" "128.0.0.0/1"
            next
        end
        """)
    expected_policy = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr 'all'
            set dstaddr6 'all'
            set srcaddr 'any-but-quarter-srcgrp'
            set srcaddr6 'all'
            set action accept
            """),
        ' ' * 8,
    )
    output = self._render(term)
    self.assertIn(expected_addrgrp, output)
    self.assertIn(expected_policy, output)

  def testExcludeOfWholeFamilyWithoutAddressesDropsIt(self):
    """Tests that excluding all of IPv6 from any source leaves only IPv4."""
    self.naming.GetNetAddr.side_effect = lambda host: [nacaddr.IP('::/0')]
    term = textwrap.dedent("""\
        term any-but-ipv6 {
          source-exclude:: ANY6
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr 'all'
            set srcaddr 'all'
            set action accept
            """),
        ' ' * 8,
    )
    output = self._render(term)
    self.assertIn(expected, output)
    self.assertNotIn('addr6', output)

  def testExcludesOfBothFamiliesWithoutAddresses(self):
    """Tests that each family gets what the excludes leave of that family."""
    self.naming.GetNetAddr.side_effect = lambda host: [
        nacaddr.IP('128.0.0.0/1'),
        nacaddr.IP('8000::/1'),
    ]
    term = textwrap.dedent("""\
        term lower-halves {
          source-exclude:: UPPER_HALVES
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr 'all'
            set dstaddr6 'all'
            set srcaddr '0.0.0.0/1'
            set srcaddr6 '::/1'
            set action accept
            """),
        ' ' * 8,
    )
    self.assertIn(expected, self._render(term))

  def testExcludeRemovingFamilyDropsIt(self):
    """Tests that a family fully excluded from the source is not rendered."""
    term = textwrap.dedent("""\
        term v6-excluded {
          source-address:: SOME_HOST SOME_HOST6
          source-exclude:: SOME_HOST6
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr 'all'
            set srcaddr '10.0.0.0/8'
            set action accept
            """),
        ' ' * 8,
    )
    # Capirca's address collapsing cannot handle dual-stack addresses with an
    # exclude (it compares netmasks across families), so skip it here.
    output = self._render(term, optimize=False)
    self.assertIn(expected, output)
    self.assertNotIn('addr6', output)
    self.assertNotIn('fec0::/10', output)

  def testExcludeOfMissingFamilyIsIgnored(self):
    """Tests that an exclude in a family without addresses is ignored.

    An IPv4-only source with an IPv6 exclude stays IPv4-only: the exclude must
    not turn into an IPv6 'all minus exclude' source group with an IPv6 'all'
    destination.
    """
    term = textwrap.dedent("""\
        term v4-with-v6-exclude {
          source-address:: SOME_HOST
          source-exclude:: SOME_EXCLUDE6
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr 'all'
            set srcaddr '10.0.0.0/8'
            set action accept
            """),
        ' ' * 8,
    )
    output = self._render(term)
    self.assertIn(expected, output)
    self.assertNotIn('addr6', output)
    self.assertNotIn('fec0:1::/32', output)

  def testTermWithoutCommonFamilyIsSkipped(self):
    """Tests that a term with no family in common is skipped, with a warning.

    The skipped term keeps its policy ID so the following IDs do not shift,
    and it leaves no addresses, services, schedules or system settings behind.
    """
    terms = textwrap.dedent("""\
        term v4-to-v6 {
          source-address:: SOME_HOST
          destination-address:: SOME_HOST6
          destination-port:: WHOIS
          protocol:: tcp
          expiration:: 2099-12-31
          action:: reject
        }
        term rendered {
          protocol:: tcp
          action:: accept
        }
        """)
    acl = fortigate.Fortigate(
        policy.ParsePolicy(GOOD_HEADER + terms, self.naming), EXP_INFO
    )
    with self.assertLogs(level='WARNING') as log:
      output = str(acl)
    self.assertEqual(len(log.output), 1, log.output)
    self.assertIn('Term v4-to-v6 will not be rendered', log.output[0])
    expected = textwrap.dedent("""\
        config firewall policy
            edit 3
                set name rendered
        """)
    self.assertIn(expected, output)
    self.assertNotIn('v4-to-v6', output)
    self.assertNotIn('config system settings', output)
    self.assertNotIn('config firewall address', output)
    self.assertNotIn('config firewall service custom', output)
    self.assertNotIn('config firewall schedule onetime', output)

  def _render_target(self, target, terms):
    """Returns the configuration for terms under a header with target."""
    header = f'header {{\n  target:: {target}\n}}\n'
    acl = fortigate.Fortigate(
        policy.ParsePolicy(header + terms, self.naming), EXP_INFO
    )
    return str(acl)

  def testInetRendersOnlyIPv4ForUnrestrictedTerm(self):
    """Tests that inet gives a term without addresses only IPv4 'all'."""
    term = textwrap.dedent("""\
        term unrestricted {
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr 'all'
            set srcaddr 'all'
            set action accept
            """),
        ' ' * 8,
    )
    output = self._render_target('fortigate from-id 2 inet', term)
    self.assertIn(expected, output)
    self.assertNotIn('addr6', output)

  def testInetLeavesOutIPv6Addresses(self):
    """Tests that inet renders only the IPv4 addresses of a dual-stack term."""
    term = textwrap.dedent("""\
        term dual-stack {
          source-address:: SOME_HOST SOME_HOST6
          destination-address:: SOME_HOST2 SOME_HOST6
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr '20.0.0.0/8'
            set srcaddr '10.0.0.0/8'
            set action accept
            """),
        ' ' * 8,
    )
    output = self._render_target('fortigate from-id 2 inet', term)
    self.assertIn(expected, output)
    self.assertNotIn('fec0::/10', output)

  def testInetSkipsTermWithOnlyIPv6Destination(self):
    """Tests that inet skips a term whose destination is only IPv6.

    Like a term without a family in common, the skipped term keeps its policy
    ID, so the following IDs do not shift.
    """
    terms = textwrap.dedent("""\
        term any-to-v6 {
          destination-address:: SOME_HOST6
          protocol:: tcp
          action:: accept
        }
        term rendered {
          protocol:: tcp
          action:: accept
        }
        """)
    with self.assertLogs(level='WARNING') as log:
      output = self._render_target('fortigate from-id 2 inet', terms)
    self.assertEqual(len(log.output), 1, log.output)
    self.assertIn('Term any-to-v6 will not be rendered', log.output[0])
    self.assertIn('    edit 3\n        set name rendered\n', output)
    self.assertNotIn('any-to-v6', output)

  def testInetSkipsIcmpv6Term(self):
    """Tests that inet skips a term with protocol icmpv6."""
    term = textwrap.dedent("""\
        term accept-icmpv6 {
          protocol:: icmpv6
          action:: accept
        }
        """)
    with self.assertLogs(level='WARNING') as log:
      output = self._render_target('fortigate from-id 2 inet', term)
    self.assertEqual(len(log.output), 1, log.output)
    self.assertIn('Term accept-icmpv6 will not be rendered', log.output[0])
    self.assertNotIn('accept-icmpv6', output)

  def testInet6RendersOnlyIPv6ForUnrestrictedTerm(self):
    """Tests that inet6 gives a term without addresses only IPv6 'all'."""
    term = textwrap.dedent("""\
        term unrestricted {
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr6 'all'
            set srcaddr6 'all'
            set action accept
            """),
        ' ' * 8,
    )
    output = self._render_target('fortigate from-id 2 inet6', term)
    self.assertIn(expected, output)
    self.assertNotIn("set dstaddr '", output)
    self.assertNotIn("set srcaddr '", output)

  def testInet6SkipsIcmpTerm(self):
    """Tests that inet6 skips a term with protocol icmp."""
    term = textwrap.dedent("""\
        term accept-icmp {
          protocol:: icmp
          action:: accept
        }
        """)
    with self.assertLogs(level='WARNING') as log:
      output = self._render_target('fortigate from-id 2 inet6', term)
    self.assertEqual(len(log.output), 1, log.output)
    self.assertIn('Term accept-icmp will not be rendered', log.output[0])
    self.assertNotIn('accept-icmp', output)

  def testMixedRendersBothFamilies(self):
    """Tests that mixed, like no address family, renders IPv4 and IPv6."""
    term = textwrap.dedent("""\
        term unrestricted {
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr 'all'
            set dstaddr6 'all'
            set srcaddr 'all'
            set srcaddr6 'all'
            set action accept
            """),
        ' ' * 8,
    )
    output = self._render_target('fortigate from-id 2 mixed', term)
    self.assertIn(expected, output)

  def testTermForOtherPlatformIsNotRendered(self):
    """Tests that a term whose platform list omits fortigate is skipped.

    The term uses protocol-except, which this generator does not support.
    Keywords are only checked on terms active on the platform, so rendering the
    term would ignore protocol-except and deny all services. The skipped term
    consumes no policy ID, like stateless reply, established and expired terms.
    """
    terms = textwrap.dedent("""\
        term juniper-only {
          platform:: juniper
          protocol-except:: tcp udp icmpv6
          action:: reject
        }
        term rendered {
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render(terms)
    expected = textwrap.dedent("""\
        config firewall policy
            edit 2
                set name rendered
        """)
    self.assertIn(expected, output)
    self.assertNotIn('juniper-only', output)
    self.assertNotIn('set action deny', output)

  def testPlatformExcludedTermIsNotRendered(self):
    """Tests that a term with platform-exclude fortigate is skipped."""
    terms = textwrap.dedent("""\
        term not-on-fortigate {
          platform-exclude:: fortigate
          protocol:: tcp
          action:: accept
        }
        term rendered {
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render(terms)
    expected = textwrap.dedent("""\
        config firewall policy
            edit 2
                set name rendered
        """)
    self.assertIn(expected, output)
    self.assertNotIn('not-on-fortigate', output)

  def testTermActiveOnFortigateIsRendered(self):
    """Tests that a term whose platform keywords allow fortigate is rendered."""
    term = textwrap.dedent("""\
        term on-fortigate {
          platform:: juniper fortigate
          platform-exclude:: paloalto
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render(term)
    expected = textwrap.dedent("""\
        config firewall policy
            edit 2
                set name on-fortigate
        """)
    self.assertIn(expected, output)

  def testTermWithNoProtocolsMatchesAllServices(self):
    """Tests that a term with no protocols gets the service 'ALL'."""
    term = textwrap.dedent("""\
        term no-protocols {
          action:: accept
        }
        """)
    self.assertIn("set service 'ALL'\n", self._render(term))

  def _render_nat64(self, terms, target='fortigate from-id 2 nat64'):
    """Renders terms that use the NAT64 test addresses under target."""
    hosts = {
        'EXTERNAL': [nacaddr.IP('198.51.100.0/24')],
        'GUEST': [nacaddr.IP('10.1.0.0/16')],
        'GUEST6': [nacaddr.IP('2001:db8:1::/48')],
        'NAT64': [nacaddr.IP('64:ff9b::/96')],
        'NAT64_HOST': [nacaddr.IP('64:ff9b::808:808/128')],
        'NAT64_SUPERNET': [nacaddr.IP('64::/16')],
        'OTHER6': [nacaddr.IP('2001:db8:2::/48')],
    }
    self.naming.GetNetAddr.side_effect = lambda host: hosts[host]
    header = textwrap.dedent(f"""\
        header {{
          target:: {target}
        }}
        """)
    return str(
        fortigate.Fortigate(
            policy.ParsePolicy(header + terms, self.naming), EXP_INFO
        )
    )

  def testNat64FollowsActionOfAcceptPolicyToNat64Prefix(self):
    """Tests that an accept policy to 64:ff9b::/96 enables NAT64."""
    term = textwrap.dedent("""\
        term to-nat64 {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr '198.51.100.0/24'
            set dstaddr6 '64:ff9b::/96'
            set srcaddr '10.1.0.0/16'
            set srcaddr6 '2001:db8:1::/48'
            set action accept
            set nat64 enable
            set service 'ALL_TCP'
            """),
        ' ' * 8,
    )
    self.assertIn(expected, self._render_nat64(term))

  def testNat64EnabledOnTermWithoutAddresses(self):
    """Tests that a term with no addresses, like an allow-all, enables NAT64."""
    term = textwrap.dedent("""\
        term allow-all {
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            set dstaddr 'all'
            set dstaddr6 'all'
            set srcaddr 'all'
            set srcaddr6 'all'
            set action accept
            set nat64 enable
            """),
        ' ' * 8,
    )
    self.assertIn(expected, self._render_nat64(term))

  def testNat64EnabledForUnrestrictedDestination(self):
    """Tests that a term with no destination addresses enables NAT64."""
    term = textwrap.dedent("""\
        term to-any {
          source-address:: GUEST GUEST6
          protocol:: tcp
          action:: accept
        }
        """)
    self.assertIn('set nat64 enable\n', self._render_nat64(term))

  def testNat64EnabledForAddressInNat64Prefix(self):
    """Tests that one address in 64:ff9b::/96 enables NAT64."""
    term = textwrap.dedent("""\
        term to-nat64-host {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64_HOST
          protocol:: tcp
          action:: accept
        }
        """)
    self.assertIn('set nat64 enable\n', self._render_nat64(term))

  def testNat64EnabledForDestinationContainingNat64Prefix(self):
    """Tests that a destination containing 64:ff9b::/96 enables NAT64."""
    term = textwrap.dedent("""\
        term to-supernet {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64_SUPERNET
          protocol:: tcp
          action:: accept
        }
        """)
    self.assertIn('set nat64 enable\n', self._render_nat64(term))

  def testNat64NotEnabledForOtherIPv6Destination(self):
    """Tests that an IPv6 destination outside 64:ff9b::/96 gets no nat64."""
    term = textwrap.dedent("""\
        term to-other {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL OTHER6
          protocol:: tcp
          action:: accept
        }
        """)
    self.assertNotIn('set nat64', self._render_nat64(term))

  def testNat64NotEnabledForIPv4OnlyPolicy(self):
    """Tests that a policy without IPv6 addresses gets no nat64.

    The destination is unrestricted, but the IPv4 source leaves only the IPv4
    family in the policy.
    """
    term = textwrap.dedent("""\
        term from-ipv4 {
          source-address:: GUEST
          protocol:: tcp
          action:: accept
        }
        """)
    self.assertNotIn('set nat64', self._render_nat64(term))

  def testNat64NotEnabledForIPv6OnlyPolicy(self):
    """Tests that a policy without IPv4 addresses gets no nat64.

    The destination is in 64:ff9b::/96, but the IPv6 source and destination
    addresses leave only the IPv6 family in the policy.
    """
    term = textwrap.dedent("""\
        term from-ipv6 {
          source-address:: GUEST6
          destination-address:: NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    self.assertNotIn('set nat64', self._render_nat64(term))

  def testNat64NotEnabledInInet6Filter(self):
    """Tests that a policy in an inet6 filter gets no nat64.

    The source and destination addresses have both families, but inet6 leaves
    only the IPv6 family in the policy.
    """
    term = textwrap.dedent("""\
        term to-nat64 {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    self.assertNotIn(
        'set nat64',
        self._render_nat64(term, target='fortigate from-id 2 inet6 nat64'))

  def testNat64NotEnabledOnDenyPolicy(self):
    """Tests that a deny policy to 64:ff9b::/96 gets no nat64."""
    term = textwrap.dedent("""\
        term deny-nat64 {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: deny
        }
        """)
    self.assertNotIn('set nat64', self._render_nat64(term))

  def testNat64NotEnabledOnRejectPolicy(self):
    """Tests that a reject policy to 64:ff9b::/96 gets no nat64."""
    term = textwrap.dedent("""\
        term reject-nat64 {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: reject
        }
        """)
    self.assertNotIn('set nat64', self._render_nat64(term))

  def testNat64NotEnabledWhenExcludesRemoveNat64Prefix(self):
    """Tests a destination whose excludes remove all of 64:ff9b::/96."""
    term = textwrap.dedent("""\
        term to-supernet-but-nat64 {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64_SUPERNET
          destination-exclude:: NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    self.assertNotIn('set nat64', self._render_nat64(term))

  def testNat64EnabledWhenExcludesLeavePartOfNat64Prefix(self):
    """Tests a destination whose excludes leave part of 64:ff9b::/96."""
    term = textwrap.dedent("""\
        term to-nat64-but-host {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          destination-exclude:: NAT64_HOST
          protocol:: tcp
          action:: accept
        }
        """)
    self.assertIn('set nat64 enable\n', self._render_nat64(term))

  def testNat64NotEnabledWithoutOption(self):
    """Tests that without the nat64 option no policy enables NAT64."""
    term = textwrap.dedent("""\
        term to-nat64 {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    self.assertNotIn(
        'set nat64', self._render_nat64(term, target='fortigate from-id 2'))

  def testNat64TermRendersPolicyWithoutNat64ThenNat64Policy(self):
    """Tests that a term to 64:ff9b::/96 renders two policies.

    FortiGate does not match IPv4 to IPv4 sessions against a policy that
    enables NAT64. So the term keeps its policy without NAT64 and gets a
    second policy, with NAT64 enabled, for NAT64 sessions.
    """
    term = textwrap.dedent("""\
        term guest-to-internet {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    expected = textwrap.indent(
        textwrap.dedent("""\
            edit 2
                set name guest-to-internet
                set comments ""
                set srcintf any
                set dstintf any
                set dstaddr '198.51.100.0/24'
                set dstaddr6 '64:ff9b::/96'
                set srcaddr '10.1.0.0/16'
                set srcaddr6 '2001:db8:1::/48'
                set action accept
                set service 'ALL_TCP'
                set schedule always
            next
            edit 3
                set name guest-to-internet-n64
                set comments ""
                set srcintf any
                set dstintf any
                set dstaddr '198.51.100.0/24'
                set dstaddr6 '64:ff9b::/96'
                set srcaddr '10.1.0.0/16'
                set srcaddr6 '2001:db8:1::/48'
                set action accept
                set nat64 enable
                set service 'ALL_TCP'
                set schedule always
            next
            """),
        ' ' * 4,
    )
    self.assertIn(expected, self._render_nat64(term))

  def testPolicyAfterNat64PolicyGetsNextIdAfterIt(self):
    """Tests that from-id counts the NAT64 policy like any other policy."""
    terms = textwrap.dedent("""\
        term guest-to-internet {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        term deny-the-rest {
          action:: deny
        }
        """)
    self.assertIn(
        '    edit 4\n        set name deny-the-rest\n',
        self._render_nat64(terms))

  def testNat64PolicyWithHashPolicyIdsDoesNotShiftOtherIds(self):
    """Tests that hash-policy-ids hashes the -n64 name without shifting IDs."""
    terms = textwrap.dedent("""\
        term guest-to-internet {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        term deny-the-rest {
          action:: deny
        }
        """)
    output = self._render_nat64(
        terms,
        target='fortigate hash-policy-ids policy-id-prefix 125 nat64',
    )
    self.assertIn(
        '    edit 131686387\n        set name guest-to-internet\n', output
    )
    self.assertIn(
        '    edit 131214664\n        set name guest-to-internet-n64\n', output
    )
    self.assertIn(
        '    edit 131671168\n        set name deny-the-rest\n', output
    )

  def testEstablishedTermGetsNoNat64PolicyAndNoIds(self):
    """Tests that a term that is not rendered gets neither policy nor an ID."""
    terms = textwrap.dedent("""\
        term established-replies {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          option:: established
          action:: accept
        }
        term guest-to-internet {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render_nat64(terms)
    self.assertNotIn('established-replies', output)
    self.assertIn('    edit 2\n        set name guest-to-internet\n', output)
    self.assertIn(
        '    edit 3\n        set name guest-to-internet-n64\n', output)

  def testNat64PolicyIdIsAutoAssignedWithoutFromId(self):
    """Tests that the NAT64 policy has ID 0, for auto-assign, without from-id."""
    term = textwrap.dedent("""\
        term guest-to-internet {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    self.assertIn(
        '    edit 0\n        set name guest-to-internet-n64\n',
        self._render_nat64(term, target='fortigate nat64'))

  def testNat64PolicyGetsNextIdAfterIdDerivedFromZones(self):
    """Tests the NAT64 policy ID when unique-term-prefixes derives the IDs."""
    term = textwrap.dedent("""\
        term guest-to-internet {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render_nat64(
        term,
        target=(
            'fortigate from-zone TRUST to-zone UNTRUST unique-term-prefixes '
            'nat64'))
    self.assertIn(
        '    edit 362210000\n'
        '        set name db0fa77c1bf4b093-guest-to-internet\n',
        output)
    self.assertIn(
        '    edit 362210001\n'
        '        set name db0fa77c1bf4b-guest-to-internet-n64\n',
        output)

  def testNat64PolicyNameWithUniqueTermPrefixes(self):
    """Tests that a shorter zone prefix makes room for the -n64 suffix.

    The term name has 24 characters. It keeps all of them in both policy
    names: the first has 10 digits of the zone hash and the NAT64 policy 6.
    """
    term = textwrap.dedent("""\
        term twenty-four-char-term-nm {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render_nat64(
        term,
        target=(
            'fortigate from-zone TRUST to-zone UNTRUST unique-term-prefixes '
            'from-id 2 nat64'))
    self.assertIn(
        '    edit 2\n        set name db0fa77c1b-twenty-four-char-term-nm\n',
        output)
    self.assertIn(
        '    edit 3\n        set name db0fa7-twenty-four-char-term-nm-n64\n',
        output)

  def testNat64PolicyNameStaysWithinMaximumLength(self):
    """Tests the NAT64 policy name of a term whose name has the maximum length.

    The term name has 35 characters, so its last 4 make room for -n64.
    """
    term = textwrap.dedent("""\
        term guest-to-internet-with-a-long-name1 {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    self.assertIn(
        '        set name guest-to-internet-with-a-long-n-n64\n',
        self._render_nat64(term))

  def testNat64PolicyNameKeepsFourDigitZonePrefix(self):
    """Tests the NAT64 policy name of a 30-character term with a zone prefix.

    The zone prefix never has fewer than 4 digits, so the term name loses its
    last 4 characters to -n64.
    """
    term = textwrap.dedent("""\
        term thirty-character-term-name-abc {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render_nat64(
        term,
        target=(
            'fortigate from-zone TRUST to-zone UNTRUST unique-term-prefixes '
            'from-id 2 nat64'))
    self.assertIn(
        '    edit 2\n        set name db0f-thirty-character-term-name-abc\n',
        output)
    self.assertIn(
        '    edit 3\n        set name db0f-thirty-character-term-name-n64\n',
        output)

  def testNat64PolicyNameOfAnotherPolicyRaises(self):
    """Tests two terms whose NAT64 policies would have the same name.

    The term names have 35 characters and differ only in the last one, which
    is not part of the names of their NAT64 policies.
    """
    terms = textwrap.dedent("""\
        term guest-to-internet-with-a-long-name1 {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        term guest-to-internet-with-a-long-name2 {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: udp
          action:: accept
        }
        """)
    with self.assertRaisesRegex(
        fortigate.FortiGateDuplicateTermError,
        'guest-to-internet-with-a-long-n-n64'):
      self._render_nat64(terms)

  def testTermWithNameOfEarlierNat64PolicyRaises(self):
    """Tests a term with the name that an earlier term's NAT64 policy has."""
    terms = textwrap.dedent("""\
        term guest {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        term guest-n64 {
          action:: deny
        }
        """)
    with self.assertRaisesRegex(
        fortigate.FortiGateDuplicateTermError,
        'Term guest-n64 has the name of the NAT64 policy of another term'):
      self._render_nat64(terms)

  def testNat64PolicyWithNameOfEarlierTermRaises(self):
    """Tests a NAT64 policy with the name that an earlier term has."""
    terms = textwrap.dedent("""\
        term guest-n64 {
          action:: deny
        }
        term guest {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    with self.assertRaisesRegex(
        fortigate.FortiGateDuplicateTermError,
        'The NAT64 policy of term guest has the name of another policy: '
        'guest-n64'):
      self._render_nat64(terms)

  def testTermInLaterFilterWithNameOfNat64PolicyRaises(self):
    """Tests that the names of NAT64 policies count in later filters too.

    The filters of a policy file go into one FortiGate config, where every
    policy name is unique.
    """
    terms = textwrap.dedent("""\
        term guest {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        header {
          target:: fortigate from-id 100
        }
        term guest-n64 {
          action:: deny
        }
        """)
    with self.assertRaisesRegex(
        fortigate.FortiGateDuplicateTermError,
        'Term guest-n64 has the name of the NAT64 policy of another term'):
      self._render_nat64(terms)

  def testNat64PolicyUsesServiceOfTerm(self):
    """Tests that both policies of a term use its one custom service."""
    self.naming.GetServiceByProto.side_effect = lambda service, protocol: [
        '8443'
    ]
    term = textwrap.dedent("""\
        term guest-to-internet {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          destination-port:: ALT_HTTPS
          action:: accept
        }
        """)
    output = self._render_nat64(term)
    self.assertEqual(1, output.count('    edit guest-to-internet-svc\n'))
    self.assertEqual(
        2, output.count("        set service 'guest-to-internet-svc'\n"))

  def testNat64PolicyUsesServiceOfTermWithOnlySourcePorts(self):
    """Tests that both policies use the one service of a source port term.

    Without destination ports, the service is for every destination port from
    the source port.
    """
    self.naming.GetServiceByProto.side_effect = lambda service, protocol: [
        '8443'
    ]
    term = textwrap.dedent("""\
        term guest-to-internet {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          source-port:: ALT_HTTPS
          action:: accept
        }
        """)
    expected_services = textwrap.dedent("""\
        config firewall service custom
            edit guest-to-internet-svc
                set tcp-portrange 1-65535:8443
            next
        end
        """)
    output = self._render_nat64(term)
    self.assertIn(expected_services, output)
    self.assertEqual(
        2, output.count("        set service 'guest-to-internet-svc'\n"))

  def testNat64PolicyUsesAddressGroupOfTerm(self):
    """Tests that both policies of a term use its one address group."""
    term = textwrap.dedent("""\
        term guest-to-internet {
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64 OTHER6
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render_nat64(term)
    self.assertEqual(
        1, output.count('    edit "guest-to-internet-dstgrp6"\n'))
    self.assertEqual(
        2, output.count("        set dstaddr6 'guest-to-internet-dstgrp6'\n"))

  def testNat64PolicyRendersCommentAndOwnerOfTermOnce(self):
    """Tests that both policies of a term have its comment and owner once."""
    term = textwrap.dedent("""\
        term guest-to-internet {
          comment:: "Guest internet access"
          owner:: netops@example.com
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render_nat64(term)
    self.assertEqual(
        2,
        output.count(
            'set comments "Guest internet access Owner: netops@example.com"\n'
        ))

  def testNat64PolicyOmitsCommentWhenNoverbose(self):
    """Tests that noverbose omits comments on both policies of a NAT64 term."""
    term = textwrap.dedent("""\
        term guest-to-internet {
          comment:: "Guest internet access"
          owner:: netops@example.com
          source-address:: GUEST GUEST6
          destination-address:: EXTERNAL NAT64
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render_nat64(
        term, target='fortigate from-id 2 nat64 noverbose'
    )
    self.assertIn('        set name guest-to-internet\n', output)
    self.assertIn('        set name guest-to-internet-n64\n', output)
    self.assertNotIn('set comments', output)

  def testServiceOverMaximumPortRangesIsSplit(self):
    """Tests that a service over 16 port ranges becomes several services."""
    self.naming.GetServiceByProto.side_effect = lambda service, protocol: [
        '3000', '3002', '3004', '3006', '3008', '3010', '3012', '3014',
        '3016', '3018', '3020', '3022', '3024', '3026', '3028', '3030',
        '3032',
    ]
    term = textwrap.dedent("""\
        term many-ports {
          destination-port:: MANY
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render(term)
    expected_services = (
        '    edit many-ports-svc-1\n'
        '        set tcp-portrange 3000 3002 3004 3006 3008 3010 3012 3014'
        ' 3016 3018 3020 3022 3024 3026 3028 3030\n'
        '    next\n'
        '    edit many-ports-svc-2\n'
        '        set tcp-portrange 3032\n'
        '    next\n'
    )
    self.assertIn(expected_services, output)
    self.assertIn(
        "set service 'many-ports-svc-1' 'many-ports-svc-2'\n", output
    )
    self.assertNotIn('edit many-ports-svc\n', output)

  def testServiceAtMaximumPortRangesIsNotSplit(self):
    """Tests that a service with exactly 16 port ranges stays one service."""
    self.naming.GetServiceByProto.side_effect = lambda service, protocol: [
        '3000', '3002', '3004', '3006', '3008', '3010', '3012', '3014',
        '3016', '3018', '3020', '3022', '3024', '3026', '3028', '3030',
    ]
    term = textwrap.dedent("""\
        term sixteen-ports {
          destination-port:: SIXTEEN
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render(term)
    self.assertIn(
        'set tcp-portrange 3000 3002 3004 3006 3008 3010 3012 3014 3016 3018'
        ' 3020 3022 3024 3026 3028 3030\n',
        output,
    )
    self.assertIn("set service 'sixteen-ports-svc'\n", output)
    self.assertNotIn('sixteen-ports-svc-1', output)

  def testPortRangesOfAllProtocolsCountTowardsMaximum(self):
    """Tests that tcp and udp port ranges together count towards the 16."""
    self.naming.GetServiceByProto.side_effect = lambda service, protocol: [
        '3000', '3002', '3004', '3006', '3008', '3010', '3012', '3014',
        '3016',
    ]
    term = textwrap.dedent("""\
        term tcp-and-udp {
          destination-port:: NINE
          protocol:: tcp udp
          action:: accept
        }
        """)
    output = self._render(term)
    expected_services = (
        '    edit tcp-and-udp-svc-1\n'
        '        set tcp-portrange'
        ' 3000 3002 3004 3006 3008 3010 3012 3014 3016\n'
        '        set udp-portrange 3000 3002 3004 3006 3008 3010 3012\n'
        '    next\n'
        '    edit tcp-and-udp-svc-2\n'
        '        set udp-portrange 3014 3016\n'
        '    next\n'
    )
    self.assertIn(expected_services, output)
    self.assertIn(
        "set service 'tcp-and-udp-svc-1' 'tcp-and-udp-svc-2'\n", output
    )

  def testSpilloverServiceKeepsSourcePorts(self):
    """Tests that the spillover service keeps the source ports of its ranges.

    This is the spillover check: a limit that reached only the first split
    service would let the spillover service, many-ports-from-ssh-svc-2, match
    port 3032 from any source port. The source ports are part of each port
    range (destination:source), so they move with the range into whichever
    service it lands in.
    """
    ports = {
        'MANY': [
            '3000', '3002', '3004', '3006', '3008', '3010', '3012', '3014',
            '3016', '3018', '3020', '3022', '3024', '3026', '3028', '3030',
            '3032',
        ],
        'SSH': ['22'],
    }
    self.naming.GetServiceByProto.side_effect = (
        lambda service, protocol: ports[service]
    )
    term = textwrap.dedent("""\
        term many-ports-from-ssh {
          destination-port:: MANY
          source-port:: SSH
          protocol:: tcp
          action:: accept
        }
        """)
    output = self._render(term)
    expected_services = (
        '    edit many-ports-from-ssh-svc-1\n'
        '        set tcp-portrange 3000:22 3002:22 3004:22 3006:22 3008:22'
        ' 3010:22 3012:22 3014:22 3016:22 3018:22 3020:22 3022:22 3024:22'
        ' 3026:22 3028:22 3030:22\n'
        '    next\n'
        # The spillover service still allows port 3032 only from port 22.
        '    edit many-ports-from-ssh-svc-2\n'
        '        set tcp-portrange 3032:22\n'
        '    next\n'
    )
    self.assertIn(expected_services, output)

if __name__ == '__main__':
  absltest.main()
