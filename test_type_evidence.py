"""Offline rendered evidence for provider type flags."""
import unittest

from panels import layout, render
from views import ip_view


def output(*flags):
    item = {
        'ip': '192.0.2.4',
        'providers': [{'provider': 'ipinfo', 'flags': flag, 'status': 'partial'} for flag in flags],
        'rating': {'grade': None, 'reasons': [], 'ready_sources': 0, 'required_sources': 3},
    }
    return '\n'.join(render(layout(ip_view({'ip_reports': [item]}), 180), False))


class TypeEvidenceTests(unittest.TestCase):
    def test_one_negative_does_not_suggest_all_types_checked(self):
        text = output({'vpn': False})
        self.assertIn('未标：VPN', text)
        self.assertIn('缺字段：机房 / 代理 / Tor', text)

    def test_all_fields_reported_false_and_all_missing(self):
        text = output(dict.fromkeys(('datacenter', 'vpn', 'proxy', 'tor'), False))
        self.assertIn('未标：机房 / VPN / 代理 / Tor', text)
        self.assertNotIn('缺字段：', text)
        self.assertIn('未知（字段缺失）', output({}))

    def test_positive_type_with_other_fields_missing(self):
        text = output({'proxy': True})
        self.assertIn('代理（ipinfo）', text)
        self.assertIn('缺字段：机房 / VPN / Tor', text)
