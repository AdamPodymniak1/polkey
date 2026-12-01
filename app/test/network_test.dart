import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

List<String> uses(String folder, String ending, RegExp pattern) => [
      for (final file in Directory(folder).listSync(recursive: true).whereType<File>())
        if (file.path.endsWith(ending) && pattern.hasMatch(file.readAsStringSync()))
          file.uri.pathSegments.last
    ];

void main() {
  test('the release has no permission to use the network', () {
    final manifest = File('android/app/src/main/AndroidManifest.xml').readAsStringSync();
    expect(manifest, isNot(contains('android.permission.INTERNET')));
    expect(manifest, isNot(contains('ACCESS_NETWORK_STATE')));
  });

  test('the code does not open network connections', () {
    final dart = RegExp(r'HttpClient|SecureSocket|RawSocket|ServerSocket|\bSocket\.|WebSocket|'
        r'RawDatagramSocket|NetworkImage|Image\.network|NetworkAssetBundle|'
        r'package:(http|dio|web_socket_channel|webview_flutter)/');
    final kotlin = RegExp(r'java\.net\.|javax\.net\.|okhttp|HttpURLConnection|HttpsURLConnection|'
        r'WebView|DownloadManager|Socket\(');
    expect(uses('lib', '.dart', dart), isEmpty);
    expect(uses('android/app/src/main/kotlin', '.kt', kotlin), isEmpty);
  });
}
