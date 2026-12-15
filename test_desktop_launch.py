"""Exercise launch errors before GUI, settings or any background work."""
import sys
import unittest
from unittest.mock import patch

import desktop


class DesktopDependency(unittest.TestCase):
    def test_cli_only_install_gives_desktop_extra_hint_before_starting(self):
        with patch.dict(sys.modules, {'webview': None}), patch.object(desktop, 'DesktopState') as state:
            with self.assertRaises(SystemExit) as error:
                desktop.main()
        state.assert_not_called()
        self.assertIn('.[desktop]', str(error.exception))
        self.assertIn('macOS', str(error.exception))

    def test_missing_dependency_inside_webview_keeps_original_error(self):
        import_module = __import__

        def broken_import(name, *args, **kwargs):
            if name == 'webview':
                raise ModuleNotFoundError('Missing UI component', name='ui_component')
            return import_module(name, *args, **kwargs)

        with patch('builtins.__import__', side_effect=broken_import), patch.object(desktop, 'DesktopState') as state:
            with self.assertRaises(ModuleNotFoundError) as error:
                desktop.main()
        state.assert_not_called()
        self.assertEqual(error.exception.name, 'ui_component')
