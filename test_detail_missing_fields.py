"""Field gaps belong to the source that reported them, not the entire report."""
import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from claude_route_watch import main
from terminal import inspect_ip_report


def snapshot():
    providers = [
        {'provider': 'First', 'status': 'partial',
         'missing_fields': ['geo.country_code', 'details.total_reports']},
        {'provider': 'Second', 'status': 'partial', 'missing_fields': ['details.vendor_risk']},
        {'provider': 'Third', 'status': 'ok', 'missing_fields': []},
    ]
    rating = {'label': '暂不评级', 'grade': None, 'ready_sources': 1, 'required_sources': 3,
              'incomplete_sources': ['First', 'Second'], 'reasons': [], 'version': 1}
    item = {'ip': '192.0.2.42', 'rating': rating, 'providers': providers}
    return {'status': 'partial', 'kind': 'machine_ip', 'ip_reports': [item]}


class DetailMissingFields(unittest.TestCase):
    def test_details_keep_the_original_source_boundaries(self):
        with patch('terminal.check_ip', return_value=snapshot()), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(['--ip', '--details']), 2)
        first, rest = out.getvalue().split('  First：')[1].split('  Second：')
        second, third = rest.split('  Third：')
        self.assertIn('缺失字段：geo.country_code、details.total_reports', first)
        self.assertNotIn('details.vendor_risk', first)
        self.assertIn('缺失字段：details.vendor_risk', second)
        self.assertNotIn('缺失字段', third)

    def test_menu_details_reuse_the_same_snapshot(self):
        with patch('terminal.check_ip') as read, patch('builtins.input', side_effect=['d', '']), \
                redirect_stdout(io.StringIO()) as out:
            self.assertTrue(inspect_ip_report(snapshot()))
        read.assert_not_called()
        self.assertEqual(out.getvalue().count('geo.country_code'), 1)

    def test_empty_or_omitted_lists_do_not_invent_missing_fields(self):
        report = snapshot()
        for source in report['ip_reports'][0]['providers'][:2]:
            source.pop('missing_fields')
        with patch('terminal.check_ip', return_value=report), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(['--ip', '--details']), 2)
        self.assertNotIn('缺失字段', out.getvalue())
