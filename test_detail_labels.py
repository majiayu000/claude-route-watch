"""Details expand the completed snapshot, including clipped source labels."""
import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from claude_route_watch import main


def render(network, *flags):
    source = {'provider': 'Example', 'status': 'partial', 'network': network}
    rating = {'label': '暂不评级', 'grade': None, 'ready_sources': 0, 'required_sources': 3,
              'incomplete_sources': ['Example'], 'reasons': [], 'version': 1}
    item = {'ip': '192.0.2.42', 'rating': rating, 'providers': [source]}
    report = {'status': 'partial', 'kind': 'machine_ip', 'ip_reports': [item]}
    with patch('terminal.check_ip', return_value=report), redirect_stdout(io.StringIO()) as out:
        status = main(['--ip', *flags])
    return status, out.getvalue()


class DetailLabels(unittest.TestCase):
    def test_details_expand_the_clipped_label_even_when_company_is_set(self):
        label = '示例公司 · ' + 'Campus ' * 12 + 'South'
        network = {'asn_label': label, 'company': 'Example Holdings'}
        with patch('panels.columns', return_value=80):
            status, summary = render(network)
        self.assertEqual(status, 2)
        self.assertIn('示例公司', summary)
        self.assertNotIn(label, summary)
        status, details = render(network, '--details')
        self.assertEqual(status, 2)
        self.assertIn(label, details)
        self.assertIn('Example Holdings', details)

    def test_isp_and_organization_are_not_dropped(self):
        for network in ({'isp': 'Example ISP'}, {'organization': 'Example Research'},
                        {'isp': 'Example ISP', 'organization': 'Example Research'}):
            with self.subTest(network=network):
                _, details = render(network, '--details')
                for value in network.values():
                    self.assertIn(value, details)

    def test_repeated_owner_is_printed_only_once(self):
        _, details = render({'asn_organization': 'Example', 'company': 'Example',
                             'isp': None}, '--details')
        self.assertEqual(details.splitlines().count('    网络：Example'), 1)
