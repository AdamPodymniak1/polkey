import 'dart:async';

import 'package:flutter/services.dart';

enum PasskeyProviderState { unsupported, enabled, disabled, unknown }

class SystemBridge {
  static const MethodChannel _channel = MethodChannel('polkey/system');

  static int _dialogs = 0;
  static bool get dialogOpen => _dialogs > 0;

  static Future<T> duringSystemDialog<T>(Future<T> Function() action) async {
    _dialogs++;
    try {
      return await action();
    } finally {
      _dialogs--;
    }
  }

  static Future<void> copySecret(String text) =>
      _channel.invokeMethod<void>('copySecret', {'text': text});

  static Future<bool> saveText(String name, String content) => duringSystemDialog(() async =>
      await _channel.invokeMethod<bool>('saveText', {'name': name, 'content': content}) ?? false);

  static Future<String?> openText() =>
      duringSystemDialog(() => _channel.invokeMethod<String>('openText'));

  static Future<bool> autofillEnabled() async =>
      await _channel.invokeMethod<bool>('autofillEnabled') ?? false;

  static Future<void> openAutofillSettings() =>
      _channel.invokeMethod<void>('openAutofillSettings');

  static Future<PasskeyProviderState> passkeyProviderState() async {
    final name = await _channel.invokeMethod<String>('passkeyProviderState');
    return PasskeyProviderState.values.asNameMap()[name] ?? PasskeyProviderState.unknown;
  }

  static Future<void> openPasskeySettings() =>
      _channel.invokeMethod<void>('openPasskeySettings');
}
