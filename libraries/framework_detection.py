"""Static technology hints from one APK's archive, manifest and XML resources.

No DEX inspection, decompilation, external commands or device access.
"""
from dataclasses import dataclass
import io
from pathlib import PurePosixPath
import re
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from androguard.core.axml import AXMLPrinter


ANDROID = '{http://schemas.android.com/apk/res/android}'
XML_LIMIT = 4 * 1024 * 1024
XML_COUNT_LIMIT = 256


@dataclass(frozen=True)
class Finding:
    name: str
    confidence: str
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class Detection:
    findings: tuple[Finding, ...]
    warnings: tuple[str, ...]

    @property
    def summary(self):
        return '; '.join(item.name + (' (probable)' if item.confidence == 'probable' else '')
                         for item in self.findings) or 'Inconclusive'


def _xml(data):
    if len(data) > XML_LIMIT:
        raise ValueError('XML resource exceeds 4 MiB')
    if data.lstrip().startswith(b'<'):
        return ET.fromstring(data)
    printer = AXMLPrinter(data)
    if not printer.is_valid():
        raise ValueError('invalid binary XML')
    return printer.get_xml_obj()


def inspect_frameworks(parsed_apk):
    """Return deterministic, non-exclusive findings with their supporting entries."""
    files = set(parsed_apk.get_files())
    findings, warnings = [], []

    def warn(message):
        if len(warnings) < 20:
            warnings.append(message)

    def add(name, evidence, confidence='high'):
        findings.append(Finding(name, confidence, tuple(sorted(set(evidence)))))

    metadata, components = {}, set()
    try:
        manifest = parsed_apk.get_android_manifest_xml()
        if manifest is not None:
            application = manifest.find('application')
            if application is not None:
                for node in application.iter():
                    name = node.get(ANDROID + 'name', '')
                    if node.tag == 'meta-data':
                        metadata[name] = node.get(ANDROID + 'value', '')
                    elif node.tag in {'application', 'activity', 'service', 'provider'}:
                        components.add(name)
    except Exception as exc:
        warn(f'Manifest inspection incomplete: {exc}')

    # Exact archive names avoid matching backup files or arbitrary cordova*.js.
    rn_bundle = sorted(path for path in files if path.startswith('assets/')
                       and PurePosixPath(path).name == 'index.android.bundle')
    rn_libs = sorted(path for path in files if re.fullmatch(r'lib/[^/]+/libreactnative(?:jni)?\.so', path))
    renamed_bundle = sorted(path for path in files if path.startswith('assets/')
                            and path.endswith(('.bundle', '.hbc')))
    if rn_bundle or rn_libs:
        add('React Native', rn_bundle or rn_libs + renamed_bundle,
            'high' if rn_bundle or rn_libs and renamed_bundle else 'probable')

    cordova = sorted(path for path in files if path.startswith('assets/')
                     and re.fullmatch(r'cordova(?:-\d+(?:\.\d+)*)?\.js', PurePosixPath(path).name))
    if cordova:
        add('Cordova', cordova)

    asset_keys = ('io.flutter.embedding.android.FlutterAssetsDir',
                  'io.flutter.embedding.engine.loader.FlutterLoader.flutter-assets-dir')
    library_keys = ('io.flutter.embedding.android.AOTSharedLibraryName',
                    'io.flutter.embedding.engine.loader.FlutterLoader.aot-shared-library-name')
    asset_dir = next((metadata[key] for key in asset_keys if metadata.get(key)), 'flutter_assets').strip('/')
    app_library = next((metadata[key] for key in library_keys if metadata.get(key)), 'libapp.so')
    asset_markers = {'AssetManifest.json', 'AssetManifest.bin', 'FontManifest.json', 'NOTICES', 'NOTICES.Z',
                     'kernel_blob.bin', 'vm_snapshot_data', 'isolate_snapshot_data'}
    flutter_assets = sorted(path for path in files if path.startswith(f'assets/{asset_dir}/')
                            and path[len(f'assets/{asset_dir}/'):] in asset_markers)
    engine = sorted(path for path in files if re.fullmatch(r'lib/[^/]+/libflutter\.so', path))
    dart = sorted(path for path in files if re.fullmatch(r'lib/[^/]+/[^/]+', path)
                  and PurePosixPath(path).name == app_library)
    embedding = (metadata.get('flutterEmbedding') in {'1', '2'} or any(
        name.startswith(('io.flutter.embedding.', 'io.flutter.app.')) for name in components))
    if engine or flutter_assets or embedding:
        evidence = engine + flutter_assets + (dart if engine else [])
        if embedding:
            evidence.append('AndroidManifest.xml: Flutter embedding')
        add('Flutter', evidence, 'high' if sum(map(bool, (engine, flutter_assets, embedding))) >= 2
            or engine and dart else 'probable')

    # Preserve the existing Xamarin store detection, with exact basenames.
    stores = {str(PurePosixPath(path).parent) for path in files if PurePosixPath(path).name == 'assemblies.blob'}
    xamarin = sorted(path for path in files if PurePosixPath(path).name == 'assemblies.manifest'
                     and str(PurePosixPath(path).parent) in stores)
    if xamarin:
        add('Xamarin', xamarin + [str(PurePosixPath(path).with_name('assemblies.blob')) for path in xamarin])

    navigation = {path for path in files if re.fullmatch(r'res/navigation(?:-[^/]+)?/[^/]+\.xml', path)}
    # Resource-table types also find graphs whose archive filenames were renamed.
    try:
        resources = parsed_apk.get_android_resources()
        if resources is not None:
            for package in resources.get_packages_names():
                for locale in resources.get_locales(package):
                    if 'navigation' not in resources.get_types(package, locale):
                        continue
                    public = ET.fromstring(resources.get_public_resources(package, locale))
                    for entry in public.findall('public'):
                        if entry.get('type') == 'navigation':
                            for _, path in resources.get_resolved_res_configs(int(entry.get('id'), 16)):
                                if isinstance(path, str) and path in files:
                                    navigation.add(path)
    except Exception as exc:
        warn(f'Navigation resource-table inspection incomplete: {exc}')

    # The old www fallback is only a probable Cordova signal when corroborated
    # by its widget configuration; ordinary local web assets are insufficient.
    cordova_fallback = not cordova and {'assets/www/index.html', 'assets/www/js/index.js', 'res/xml/config.xml'} <= files
    candidates = sorted(navigation)
    if len(candidates) > XML_COUNT_LIMIT:
        warn(f'Navigation inspection limited to {XML_COUNT_LIMIT} XML resources')
        candidates = candidates[:XML_COUNT_LIMIT]
    if cordova_fallback:
        candidates.append('res/xml/config.xml')
    graphs = []
    if candidates:
        try:
            with ZipFile(io.BytesIO(parsed_apk.get_raw())) as archive:
                for path in candidates:
                    try:
                        if archive.getinfo(path).file_size > XML_LIMIT:
                            raise ValueError('XML resource exceeds 4 MiB')
                        with archive.open(path) as stream:
                            root = _xml(stream.read(XML_LIMIT + 1))
                        if path in navigation and root.tag == 'navigation':
                            graphs.append(path)
                        if path == 'res/xml/config.xml' and root.tag == '{http://www.w3.org/ns/widgets}widget':
                            add('Cordova', ['assets/www/index.html', 'assets/www/js/index.js', path], 'probable')
                    except Exception as exc:
                        warn(f'{path}: {exc}')
        except Exception as exc:
            warn(f'XML archive inspection incomplete: {exc}')
    if graphs:
        # XML alone cannot distinguish AndroidX from legacy Navigation releases.
        add('Android Navigation (XML)', graphs)

    return Detection(tuple(sorted(findings, key=lambda item: item.name)), tuple(warnings))
