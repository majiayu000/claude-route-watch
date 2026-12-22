"""Progress cleanup on simulated terminals only."""
import io
import os
import unittest
from unittest.mock import Mock, patch

import panels
import views


class LiveCursor(unittest.TestCase):
    def setUp(self):
        self.stream = io.StringIO()
        for target in (patch('sys.stdout', self.stream), patch.object(self.stream, 'isatty', return_value=True),
                       patch.dict(os.environ, {'TERM': 'xterm'}, clear=True)):
            target.start()
            self.addCleanup(target.stop)

    def assert_cursor_restored(self):
        self.assertTrue(self.stream.getvalue().startswith('\033[?25l'))
        self.assertTrue(self.stream.getvalue().endswith('\033[?25h'))

    def test_interrupt_during_first_draw(self):
        with self.assertRaises(KeyboardInterrupt):
            with panels.Live(Mock(side_effect=KeyboardInterrupt)):
                self.fail('first draw should have been interrupted')
        self.assert_cursor_restored()

    def test_thread_start_error_still_clears_first_frame(self):
        with patch('threading.Thread.start', side_effect=RuntimeError('start failed')):
            with self.assertRaisesRegex(RuntimeError, 'start failed'):
                with panels.Live(views.progress_view('machine')):
                    self.fail('thread should not have started')
        self.assertIn('\033[J', self.stream.getvalue())
        self.assert_cursor_restored()

    def test_error_while_clearing_region(self):
        live = panels.Live(views.progress_view('machine'))
        with patch.object(live.region, 'clear', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                with live:
                    pass
        self.assert_cursor_restored()
