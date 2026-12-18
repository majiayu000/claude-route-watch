"""Use the same completion marks in a progress frame and the final dashboard."""
import unittest

from panels import layout, render
from views import ip_view, progress_view


def steps(view):
    return next(row for row in render(layout(view, 80), colored=False) if row.startswith('检测'))


def frame(status):
    events = [('source', {'provider': 'ipapi.is'}),
              ('source_done', {'provider': 'ipapi.is', 'status': status}),
              ('source', {'provider': 'scamalytics'})]
    return progress_view('machine')({'events': events}, '⠋', 1.0)


def result(status):
    rating = {'grade': None, 'reasons': [], 'ready_sources': int(status == 'ok'), 'required_sources': 3}
    item = {'ip': '192.0.2.7', 'providers': [{'provider': 'ipapi.is', 'status': status}], 'rating': rating}
    return ip_view({'kind': 'machine_ip', 'ip_reports': [item]})


class SourceStepMarks(unittest.TestCase):
    def test_rate_limit_is_not_a_success_before_the_next_source_finishes(self):
        view = frame('rate_limited')
        self.assertIn('已限流', '\n'.join(render(layout(view, 80), colored=False)))
        self.assertIn('! ipapi.is', steps(view))
        self.assertIn('! ipapi.is', steps(result('rate_limited')))

    def test_partial_or_unknown_sources_do_not_get_success_ticks(self):
        for status in ('partial', 'unknown'):
            for build in (frame, result):
                with self.subTest(status=status, build=build.__name__):
                    self.assertIn('! ipapi.is', steps(build(status)))

    def test_other_marks_and_in_flight_sources_keep_their_meaning(self):
        for status, mark in (('ok', '✓'), ('error', '✗'), ('skipped', '○')):
            current = steps(frame(status))
            self.assertIn(mark + ' ipapi.is', current)
            self.assertIn('⠋ scamalytics', current)
            self.assertIn('· abuseipdb', current)
            self.assertIn(mark + ' ipapi.is', steps(result(status)))
