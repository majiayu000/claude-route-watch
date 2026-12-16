"""Offline rendering in split terminal panes."""
import io
import os
import re
import unittest
from unittest.mock import patch

import panels
import views


class NarrowDashboard(unittest.TestCase):
    def test_narrow_layout_preserves_box_edges_and_only_uses_available_cells(self):
        view = views.progress_view('route', '示例 e\u0301' * 10)({}, '⠋', 0)
        for columns in (1, 3, 8, 12, 13, 20, 24, 29, 30, 79, 80):
            with self.subTest(columns=columns):
                lines = panels.layout(view, columns)
                self.assertTrue(all(panels.width(row) <= columns for row in lines))
                if columns >= 13:
                    for row in panels.render(lines, colored=False):
                        if row.startswith(('╭', '│', '╰')):
                            self.assertEqual(panels.cw(row), columns)
                            self.assertTrue(row.endswith(('╮', '│', '╯')))

    def test_region_can_clear_one_row_per_line_even_with_color(self):
        view = views.ip_view({'kind': 'machine_ip', 'ip_reports': []}, interactive=True)
        output = io.StringIO()
        with patch('sys.stdout', output), patch.object(output, 'isatty', return_value=True), \
                patch.dict(os.environ, {'TERM': 'xterm'}, clear=True), \
                patch('panels.columns', return_value=24):
            region = panels.Region()
            region.draw(view)
            rows = re.sub(r'\033\[[0-9;]*m', '', output.getvalue()).splitlines()
            self.assertEqual(sum(max(1, (panels.cw(row) + 23) // 24) for row in rows), region.drawn)
            region.clear()
        self.assertTrue(output.getvalue().endswith(f'\033[{len(rows)}F\033[J'))
