"""Synthetic, offline checks for clipping and fixed-width panel borders."""
import unittest
from unittest.mock import patch

import panels


class StyledClipping(unittest.TestCase):
    def test_full_first_segment_still_reserves_a_cell_for_ellipsis(self):
        self.assertEqual(panels.fit([('abcd', 'b'), ('next', 'ok')], 4), [('abc…', 'b')])
        self.assertEqual(panels.fit([('xy', 'h'), ('中文', 'acc')], 4), [('xy', 'h'), ('…', 'acc')])

    def test_exact_fit_keeps_styles_and_combining_marks(self):
        line = [('e\u0301', 'ok'), ('你好', 'b')]
        self.assertEqual(panels.fit(line, 5), line)
        self.assertEqual(panels.fit(line, 2), [('e\u0301', 'ok'), ('…', 'b')])
        self.assertEqual(panels.fit(line, 0), [])

    def test_full_body_segment_does_not_expand_wide_panel(self):
        row = [('x' * 35, 'b'), ('next', 'ok')]
        boxes = [panels.box(title, [row], 39) for title in ('Left', 'Right')]
        merged = panels.side_by_side(*boxes)
        self.assertTrue(all(panels.width(line) == 80 for line in merged))

    def test_long_clipped_segment_stops_measuring_after_overflow(self):
        line = [('e\u0301', 'ok'), ('中' * 131072, 'b'), ('tail', 'dim')]
        original = panels.unicodedata.combining
        with patch.object(panels.unicodedata, 'combining', wraps=original) as combining:
            self.assertEqual(panels.fit(line, 6), [('e\u0301', 'ok'), ('中中…', 'b')])
            self.assertLessEqual(combining.call_count, 6)

    def test_exact_fit_and_zero_width_suffix_are_not_clipped(self):
        line = [('a', 'h'), ('\u0301', 'ok'), ('', 'dim')]
        self.assertEqual(panels.fit(line, 1), line)
        self.assertEqual(panels.fit(line + [('b', 'b')], 1), [('…', 'h')])
