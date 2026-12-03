# Mango launcher and APK technology detection

## Starting Mango

Run the existing `mango` command directly, or use its absolute path:

```sh
/Users/ch0pin/Desktop/medusa/mango
```

The launcher prefers `/Users/ch0pin/Desktop/medusa/.venv/bin/python` when executable. It sets the virtual environment and its command search path only for Mango and child processes; shell activation and changes to your shell configuration are unnecessary. Arguments, including database filenames containing spaces, are forwarded unchanged. If the local environment is absent, it retains the existing `python3` fallback. The Medusa launcher is unchanged.

## Detection scope

Detection reads one imported APK's archive-entry names, already-parsed manifest, resource table and selected XML resources. It uses Python's standard library and Mango's existing Androguard dependency. It performs no DEX inspection, decompilation, external-tool invocation, device queries or split collection. Device-pull commands retain their existing behavior.

Findings are independent and sorted, so a mixed application can show `Cordova; Flutter; React Native` regardless of ZIP ordering. Weaker matches include `(probable)`. With insufficient evidence, the result is `Inconclusive`; that does not establish that the app is native or lacks an embedded framework. All findings describe packaged indicators, not verified execution or the technology used by every screen.

| Detection | Evidence used |
| --- | --- |
| Flutter | Recognizable payloads in the Flutter assets directory, manifest embedding metadata/components, and native Flutter libraries when supplied in this APK. Two independent indicator groups, or the engine/AOT library pair, produce the stronger label; one produces `Flutter (probable)`. |
| React Native | The exact default asset basename `index.android.bundle`; or a React Native native library corroborated by a bundle/HBC asset. A native-library-only match is probable. A renamed bundle or Hermes library alone is insufficient. |
| Cordova | An exact `cordova.js` or legacy versioned Cordova JS filename under assets. The fallback requires both standard `assets/www` files and a valid widget configuration at `res/xml/config.xml`, and is labelled probable. Cordova evidence does not establish Ionic. |
| Xamarin | The existing `assemblies.manifest` and `assemblies.blob` pair in the same archive directory. This retains the older detector's supported family; newer .NET/MAUI packaging is outside this update. |
| Android Navigation (XML) | A decoded XML resource whose root is `navigation`. Candidates come from navigation directories (including qualifiers) and the resource table's navigation type, which also handles renamed archive paths. |

Flutter supports the current manifest keys `io.flutter.embedding.android.FlutterAssetsDir` / `AOTSharedLibraryName` and their older `io.flutter.embedding.engine.loader.FlutterLoader.flutter-assets-dir` / `aot-shared-library-name` counterparts. These follow the [Flutter engine configuration](https://github.com/flutter/flutter/blob/master/engine/src/flutter/shell/platform/android/io/flutter/embedding/engine/flags/FlutterEngineFlags.java). A base-only APK can therefore identify Flutter through assets and manifest evidence without its native libraries.

The Navigation label deliberately describes the XML format: XML alone cannot distinguish AndroidX from the legacy Navigation library. Code-defined Kotlin/Compose graphs and active graph usage remain outside this detector. The detector limits XML inspection to 256 navigation candidates and 4 MiB per XML entry, reports parse/limit warnings, and retains other successful findings when one resource is malformed. It does not extract APK contents to disk.

`libraries.framework_detection.inspect_frameworks()` returns findings with confidence, evidence entries and warnings. The existing database `framework` text column stores the human-readable summary; the database schema and application-detail layout remain compatible. Detailed evidence is not added to the database in this update.

## Existing imports

Re-import the original APK to refresh a previously stored result. Mango updates only that APK's framework summary when its SHA already exists. It preserves the application row, notes, components and other analysis, and avoids rerunning full analysis or secret scanning. Simply loading an older database record retains its previous stored result until re-import.

## Validation

The focused checks cover positive indicators, misleading filenames, incomplete inputs, mixed-framework ordering, malformed/oversized XML, resource-table lookup, database preservation, and launcher argument/exit-status behavior. Local SDK fixtures exercise actual binary manifests, Cordova configuration and navigation XML, including resource paths shortened by `aapt2`. The SDK is used only to build test fixtures; production detection invokes no external tools and installs nothing on devices.

```sh
/Users/ch0pin/Desktop/medusa/.venv/bin/python -B -m unittest discover -s /Users/ch0pin/Desktop/medusa/tests -p test_framework_detection.py
/Users/ch0pin/Desktop/medusa/.venv/bin/python -B -m unittest discover -s /Users/ch0pin/Desktop/medusa/tests -p test_mango_launcher.py
```
