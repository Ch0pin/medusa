"""Single-APK detector tests: no decompilation, DEX reads, devices or processes."""
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from libraries.framework_detection import inspect_frameworks
from libraries.lib_guava import Guava
from libraries.db import ApkDatabase


def fixture(files=(), metadata=None, components=(), resources=None):
    root = ET.Element('manifest')
    app = ET.SubElement(root, 'application')
    ns = '{http://schemas.android.com/apk/res/android}'
    for name, value in (metadata or {}).items():
        ET.SubElement(app, 'meta-data', {ns + 'name': name, ns + 'value': value})
    for name in components:
        ET.SubElement(app, 'activity', {ns + 'name': name})
    data = files if isinstance(files, dict) else dict.fromkeys(files, b'fixture')
    raw = io.BytesIO()
    with ZipFile(raw, 'w') as archive:
        for name, body in data.items():
            archive.writestr(name, body)
    return SimpleNamespace(get_files=lambda: list(data), get_android_manifest_xml=lambda: root,
                           get_android_resources=lambda: resources, get_raw=lambda: raw.getvalue())


class FrameworkTests(unittest.TestCase):
    def detect(self, *args, **kwargs):
        return inspect_frameworks(fixture(*args, **kwargs))

    def test_flutter_base_assets_and_embedding_without_native_libraries(self):
        result = self.detect(['assets/flutter_assets/AssetManifest.bin'], {'flutterEmbedding': '2'})
        self.assertEqual(result.summary, 'Flutter')
        self.assertEqual(result.findings[0].confidence, 'high')
        self.assertIn('AndroidManifest.xml: Flutter embedding', result.findings[0].evidence)

    def test_flutter_asset_and_manifest_indicators_work_independently(self):
        for apk in (fixture(['assets/flutter_assets/FontManifest.json']), fixture(metadata={'flutterEmbedding': '2'}),
                    fixture(components=['io.flutter.embedding.android.FlutterActivity'])):
            with self.subTest(apk=apk):
                self.assertEqual(inspect_frameworks(apk).summary, 'Flutter (probable)')

    def test_flutter_debug_payload_does_not_require_libapp(self):
        self.assertEqual(self.detect(['lib/arm64-v8a/libflutter.so', 'assets/flutter_assets/kernel_blob.bin']).summary, 'Flutter')

    def test_flutter_library_pair_preserves_existing_detection(self):
        self.assertEqual(self.detect(['lib/arm64-v8a/libflutter.so', 'lib/arm64-v8a/libapp.so']).summary, 'Flutter')

    def test_flutter_current_and_legacy_manifest_asset_library_overrides(self):
        for prefix, asset, lib in (
            ('io.flutter.embedding.android.', 'FlutterAssetsDir', 'AOTSharedLibraryName'),
            ('io.flutter.embedding.engine.loader.FlutterLoader.', 'flutter-assets-dir', 'aot-shared-library-name'),
        ):
            with self.subTest(prefix=prefix):
                metadata = {prefix + asset: 'custom_dart', prefix + lib: 'custom_aot.so'}
                result = self.detect(['assets/custom_dart/AssetManifest.bin', 'lib/arm64-v8a/libflutter.so',
                                      'lib/arm64-v8a/custom_aot.so'], metadata)
                self.assertEqual(result.summary, 'Flutter')
                self.assertIn('assets/custom_dart/AssetManifest.bin', result.findings[0].evidence)
                self.assertIn('lib/arm64-v8a/custom_aot.so', result.findings[0].evidence)

    def test_generic_and_backup_files_do_not_establish_a_framework(self):
        for files in (['lib/arm64-v8a/libapp.so'], ['assets/flutter_assets/icon.png'],
                      ['assets/index.android.bundle.old'], ['docs/index.android.bundle'],
                      ['assets/mycordova_helper.js'], ['assets/cordova_plugins.js'],
                      ['assets/www/index.html', 'assets/www/js/index.js'],
                      ['assets/main.bundle'], ['lib/arm64-v8a/libhermes.so']):
            with self.subTest(files=files):
                self.assertEqual(self.detect(files).summary, 'Inconclusive')

    def test_cordova_filename_is_not_labelled_ionic(self):
        for name in ('assets/www/cordova.js', 'assets/www/cordova-2.9.0.js'):
            with self.subTest(name=name):
                self.assertEqual(self.detect([name]).summary, 'Cordova')

    def test_cordova_prefixed_web_assets_need_widget_configuration(self):
        files = {'assets/www/index.html': b'', 'assets/www/js/index.js': b'',
                 'res/xml/config.xml': b'<widget xmlns="http://www.w3.org/ns/widgets"/>'}
        self.assertEqual(self.detect(files).summary, 'Cordova (probable)')
        files['res/xml/config.xml'] = b'<unrelated/>'
        self.assertEqual(self.detect(files).summary, 'Inconclusive')

    def test_react_native_default_and_corroborated_renamed_bundle(self):
        self.assertEqual(self.detect(['assets/index.android.bundle']).summary, 'React Native')
        self.assertEqual(self.detect(['lib/arm64-v8a/libreactnative.so', 'assets/renamed.hbc']).summary, 'React Native')
        self.assertEqual(self.detect(['lib/arm64-v8a/libreactnativejni.so']).summary, 'React Native (probable)')

    def test_multiple_frameworks_are_stable_across_archive_order(self):
        files = ['assets/index.android.bundle', 'assets/www/cordova.js',
                 'lib/arm64-v8a/libflutter.so', 'lib/arm64-v8a/libapp.so']
        first = self.detect(files)
        second = self.detect(list(reversed(files)))
        self.assertEqual(first, second)
        self.assertEqual(first.summary, 'Cordova; Flutter; React Native')

    def test_legacy_xamarin_store_pair(self):
        self.assertEqual(self.detect(['assemblies/assemblies.manifest', 'assemblies/assemblies.blob']).summary, 'Xamarin')
        self.assertEqual(self.detect(['assemblies/assemblies.manifest']).summary, 'Inconclusive')

    def test_navigation_checks_graph_content_and_handles_qualifiers(self):
        result = self.detect({'res/navigation/main.xml': b'<navigation><fragment/></navigation>',
                              'res/navigation-land/main.xml': b'<navigation/>',
                              'res/navigation/unrelated.xml': b'<resources/>'})
        self.assertEqual(result.summary, 'Android Navigation (XML)')
        self.assertEqual(result.findings[0].evidence, ('res/navigation-land/main.xml', 'res/navigation/main.xml'))

    def test_navigation_resolves_renamed_entries_through_resource_table(self):
        resources = SimpleNamespace(
            get_packages_names=lambda: ['fixture'], get_locales=lambda package: ['\0\0'],
            get_types=lambda *args: ['navigation'],
            get_public_resources=lambda *args: b'<resources><public type="navigation" name="main" id="0x7f010000"/></resources>',
            get_resolved_res_configs=lambda rid: [(None, 'res/a.xml'), (None, 'res/b.xml')],
        )
        result = self.detect({'res/a.xml': b'<navigation/>', 'res/b.xml': b'<navigation/>'}, resources=resources)
        self.assertEqual(result.summary, 'Android Navigation (XML)')
        self.assertEqual(result.findings[0].evidence, ('res/a.xml', 'res/b.xml'))

    def test_malformed_xml_does_not_hide_other_findings(self):
        result = self.detect({'assets/index.android.bundle': b'', 'res/navigation/broken.xml': b'<navigation>'})
        self.assertEqual(result.summary, 'React Native')
        self.assertTrue(result.warnings)

    def test_bad_manifest_and_resource_table_are_nonfatal(self):
        apk = fixture(['assets/index.android.bundle'])
        apk.get_android_manifest_xml = Mock(side_effect=ValueError('broken manifest'))
        apk.get_android_resources = Mock(side_effect=ValueError('broken resource table'))
        result = inspect_frameworks(apk)
        self.assertEqual(result.summary, 'React Native')
        self.assertEqual(len(result.warnings), 2)

    def test_xml_read_limits_are_reported(self):
        with patch('libraries.framework_detection.XML_LIMIT', 8):
            result = self.detect({'res/navigation/main.xml': b'<navigation/>'})
        self.assertEqual(result.summary, 'Inconclusive')
        self.assertTrue(result.warnings)
        with patch('libraries.framework_detection.XML_COUNT_LIMIT', 1):
            result = self.detect({'res/navigation/a.xml': b'<navigation/>', 'res/navigation/b.xml': b'<navigation/>'})
        self.assertEqual(len(result.findings[0].evidence), 1)
        self.assertTrue(result.warnings)

    def test_detector_never_reads_dex_or_extracts_archive(self):
        apk = fixture(['classes.dex', 'assets/index.android.bundle'])
        apk.get_dex = Mock(side_effect=AssertionError('DEX access'))
        apk.get_raw = Mock(side_effect=AssertionError('no XML archive access needed'))
        self.assertEqual(inspect_frameworks(apk).summary, 'React Native')
        apk.get_dex.assert_not_called()
        apk.get_raw.assert_not_called()


class FrameworkRefreshTests(unittest.TestCase):
    def test_framework_refresh_preserves_schema_application_fields_and_notes(self):
        with tempfile.TemporaryDirectory() as directory:
            db = ApkDatabase(str(Path(directory) / 'fixture.db'))
            self.addCleanup(db.connection.close)
            original = tuple(['sha'] + [f'value-{i}' for i in range(1, 16)] + ['None Detected'])
            db.update_application(original)
            db.insert_note(('sha', 'operator note'))
            columns = db.query_db('PRAGMA table_info(Application)')
            with patch('libraries.lib_guava.apk.APK', return_value=fixture(metadata={'flutterEmbedding': '2'})):
                result = Guava(db).refresh_framework('/tmp/fixture.apk', 'sha')
            current = db.get_app_info('sha')
            self.assertEqual(len(current), 1)
            self.assertEqual(current[0][:16], original[:16])
            self.assertEqual(current[0][16], result)
            self.assertEqual(result, 'Flutter (probable)')
            self.assertEqual(db.get_all_notes('sha')[0][2], 'operator note')
            self.assertEqual(db.query_db('PRAGMA table_info(Application)'), columns)

    def test_existing_import_refreshes_detection_without_repeating_full_analysis(self):
        from libraries.lib_mango import parser
        guava, database = Mock(), Mock()
        guava.sha256sum.return_value = 'same-sha'
        guava.sha256Exists.return_value = [('existing',)]
        app = SimpleNamespace(guava=guava, database=database, print_application_info=Mock())
        parser.real_import(app, '/tmp/existing.apk')
        guava.refresh_framework.assert_called_once_with('/tmp/existing.apk', 'same-sha')
        guava.full_analysis.assert_not_called()
        database.get_app_info.assert_called_once_with('same-sha')


@unittest.skipUnless(os.environ.get('MANGO_APK_INTEGRATION') == '1', 'set MANGO_APK_INTEGRATION=1 for binary resource fixtures')
class BinaryResourceTests(unittest.TestCase):
    def test_base_only_flutter_and_renamed_binary_navigation_resources(self):
        from androguard.core.apk import APK
        aapt = shutil.which('aapt2')
        android = Path(os.environ['ANDROID_HOME']) / 'platforms/android-35/android.jar'
        with tempfile.TemporaryDirectory(prefix='mango-framework-binary-') as directory:
            root = Path(directory)
            res = root / 'res/navigation'
            res.mkdir(parents=True)
            (res / 'main.xml').write_text('<navigation xmlns:android="http://schemas.android.com/apk/res/android" android:id="@+id/main"/>')
            (root / 'res/xml').mkdir()
            (root / 'res/xml/config.xml').write_text('<widget xmlns="http://www.w3.org/ns/widgets"/>')
            manifest = root / 'AndroidManifest.xml'
            manifest.write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.framework.fixture" android:versionCode="1">'
                                '<application android:hasCode="false"><meta-data android:name="flutterEmbedding" android:value="2"/></application></manifest>')
            compiled, original, renamed = root / 'compiled.zip', root / 'base.apk', root / 'renamed.apk'
            for command in ([aapt, 'compile', '--dir', str(root / 'res'), '-o', str(compiled)],
                            [aapt, 'link', '-I', str(android), '--manifest', str(manifest), '-o', str(original), str(compiled)],
                            [aapt, 'optimize', '--shorten-resource-paths', '-o', str(renamed), str(original)]):
                subprocess.run(command, check=True, capture_output=True, timeout=30)
            for path in (original, renamed):
                with ZipFile(path, 'a') as archive:
                    archive.writestr('assets/flutter_assets/AssetManifest.bin', b'fixture')
                    archive.writestr('assets/www/index.html', b'fixture')
                    archive.writestr('assets/www/js/index.js', b'fixture')
                parsed = APK(str(path))
                result = inspect_frameworks(parsed)
                expected = 'Android Navigation (XML); Flutter' if path == renamed else 'Android Navigation (XML); Cordova (probable); Flutter'
                self.assertEqual(result.summary, expected)
                self.assertEqual(result.warnings, ())
                if path == renamed:
                    self.assertFalse(any(name.startswith('res/navigation/') for name in parsed.get_files()))


if __name__ == '__main__':
    unittest.main()
