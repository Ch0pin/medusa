"""Exercise the POSIX launcher with inert Python entrypoints and quoted arguments."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class MangoLauncherTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='mango launcher ')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        shutil.copy2(Path(__file__).resolve().parents[1] / 'mango', self.root / 'mango')
        (self.root / 'mango.py').write_text(
            'import json, os, sys, shutil\n'
            'print(json.dumps({"args":sys.argv[1:], "python":sys.executable, '
            '"child_python":shutil.which("python"), "venv":os.getenv("VIRTUAL_ENV")}))\n'
            'sys.exit(int(os.getenv("FIXTURE_EXIT", "0")))\n')
        self.env = dict(os.environ, PATH='/usr/bin:/bin')
        self.env.pop('VIRTUAL_ENV', None)

    def run_launcher(self, *args):
        return subprocess.run(['/bin/sh', str(self.root / 'mango'), *args], env=self.env,
                              cwd='/private/tmp', capture_output=True, text=True, timeout=10)

    def test_local_venv_without_activation_preserves_arguments_and_exit_status(self):
        python = self.root / '.venv/bin/python'
        python.parent.mkdir(parents=True)
        python.symlink_to(sys.executable)
        self.env['FIXTURE_EXIT'] = '7'
        result = self.run_launcher('a database.db', '', 'literal;$value', '-h')
        self.assertEqual(result.returncode, 7, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload['args'], ['a database.db', '', 'literal;$value', '-h'])
        self.assertEqual(Path(payload['python']).resolve(), python.resolve())
        self.assertEqual(payload['child_python'], str(python))
        self.assertEqual(payload['venv'], str(self.root / '.venv'))

    def test_global_python_fallback_and_zero_arguments(self):
        directory = self.root / 'global-bin'
        directory.mkdir()
        (directory / 'python3').symlink_to(sys.executable)
        self.env['PATH'] = str(directory) + os.pathsep + self.env['PATH']
        result = self.run_launcher()
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload['args'], [])
        self.assertEqual(Path(payload['python']).resolve(), (directory / 'python3').resolve())
        self.assertIsNone(payload['venv'])


if __name__ == '__main__':
    unittest.main()
