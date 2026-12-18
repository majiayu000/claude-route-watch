"""Synthetic, offline checks for clipping and fixed-width panel borders."""
import unittest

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
