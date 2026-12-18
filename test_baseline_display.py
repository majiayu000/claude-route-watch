"""Render retained and newly adopted baselines from offline route snapshots."""
from contextlib import redirect_stdout
import io
import unittest
from unittest.mock import patch

from claude_route_watch import judge_exit
from terminal import print_route_report


IP = '192.0.2.7'


def dashboard(endpoint, current=None, previous=IP):
    report = {'expected': 'Node', 'score': 0 if endpoint == 'DIRECT' else 100,
              'observed_endpoints': [endpoint], 'observed_connections': 1}
    rep = {'status': 'unknown', 'ip_reports': [], 'probe': {'status': 'unknown'}}
    if current:
        rep.update(status='partial', probed_node=endpoint,
                   probe={'status': 'verified', 'ips': [current], 'observed_stable': True})
    report['reputation'] = rep
    result = judge_exit(report, rep, [previous] if previous else None, 'Node')
    if result['status'] == 'observed':
        # The watch loop records the first stable exit after judging this sample.
        result['baseline_ips'] = [current]
    report['exit'] = result
    with patch('panels.columns', return_value=80), redirect_stdout(io.StringIO()) as out:
        print_route_report(report)
    return out.getvalue()


class BaselineDisplay(unittest.TestCase):
    def test_unknown_exit_does_not_claim_to_replace_the_reference(self):
        screen = dashboard('Node')
        self.assertIn('未确认', screen)
        self.assertNotIn('本次出口，之后以它为准', screen)
        self.assertIn('保留原基准，本次未比较', screen)

    def test_direct_route_keeps_the_warning_and_previous_reference(self):
        screen = dashboard('DIRECT')
        self.assertIn('有风险', screen)
        self.assertNotIn('本次出口，之后以它为准', screen)
        self.assertIn('保留原基准，本次未比较', screen)

    def test_first_stable_reference_and_actual_comparisons_are_unchanged(self):
        self.assertIn('本次出口，之后以它为准', dashboard('Node', IP, previous=None))
        self.assertIn('和基准相同', dashboard('Node', IP))
        self.assertIn(IP + ' → 已变', dashboard('Node', '192.0.2.9'))
        self.assertNotIn('基准', dashboard('Node', previous=None))
