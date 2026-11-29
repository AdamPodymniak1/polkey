class DeviceMessage {
  const DeviceMessage({
    required this.isError,
    required this.module,
    required this.code,
    this.data = const {},
    this.detail,
  });

  final bool isError;
  final String module;
  final String code;
  final Map<String, dynamic> data;
  final String? detail;

  bool isEvent(String eventModule, String event) =>
      !isError && module == eventModule && code == event;

  static DeviceMessage? fromJson(Object? json) {
    if (json is! Map<String, dynamic>) return null;
    final type = json['type'];
    final module = json['module'];
    if (module is! String || (type != 'event' && type != 'error')) return null;
    final code = json[type == 'event' ? 'event' : 'error_code'];
    if (code is! String) return null;
    final data = json['data'];
    final detail = json['message'];
    return DeviceMessage(
      isError: type == 'error',
      module: module,
      code: code,
      data: data is Map<String, dynamic> ? data : const {},
      detail: detail is String ? detail : null,
    );
  }
}

class PasswordEntry {
  const PasswordEntry(this.site, this.login, this.weak);
  final String site;
  final String login;
  final bool weak;
}

class StorageStats {
  const StorageStats(this.total, this.used, this.free, this.percent, this.passwords, this.passkeys);
  final int total;
  final int used;
  final int free;
  final num percent;
  final int passwords;
  final int passkeys;
}

class DeviceFeatures {
  const DeviceFeatures({
    this.passwordManager = true,
    this.fingerprint = true,
    this.bluetooth = true,
  });
  final bool passwordManager;
  final bool fingerprint;
  final bool bluetooth;
}

class BluetoothInfo {
  const BluetoothInfo({
    required this.enabled,
    required this.running,
    required this.connected,
    required this.pairing,
    required this.bonds,
  });
  final bool enabled;
  final bool running;
  final bool connected;
  final bool pairing;
  final int bonds;
}

class CommandException implements Exception {
  const CommandException(this.message, [this.code]);
  final String message;
  final String? code;
  @override
  String toString() => message;
}

const Map<String, String> deviceErrors = {
  'TOUCH_BUSY': 'The device is waiting for another confirmation.',
  'TOUCH_TIMEOUT': 'No confirmation on the device, operation cancelled.',
  'TOUCH_CANCELLED': 'Operation cancelled on the device.',
  'UNKNOWN_FINGER': 'Finger not recognised.',
  'STORAGE_TAMPERED': 'Storage was modified outside the device. Only a factory reset is possible.',
  'USB_ONLY': 'This operation is only available over USB.',
  'SESSION_BUSY': 'The device is in use over USB.',
  'SESSION_TAKEN': 'The session was taken over over USB.',
  'BAD_PIN_ATTEMPT': 'Wrong PIN.',
  'MAX_ATTEMPTS_EXCEEDED': 'Too many wrong PIN attempts. The device was wiped.',
  'PIN_TOO_SHORT': 'The PIN is too short.',
  'PIN_UNCHANGED': 'The new PIN must differ from the current one.',
  'PIN_CHANGE_REQ': 'Change your PIN first.',
  'PIN_REQ': 'Enter the PIN again.',
  'INVALID_SECRET': 'Invalid TOTP secret.',
  'NOT_FOUND': 'Not found on the device.',
  'ALREADY_EXISTS': 'This entry already exists.',
  'IDENTIFIER_TOO_LONG': 'The site or login is too long.',
  'PASS_TOO_LONG': 'The password is too long.',
  'NOT_RUNNING': 'Bluetooth is not running on the device.',
  'NOT_SUPPORTED': 'This firmware has no Bluetooth support.',
  'DISCONNECTED': 'The device was disconnected.',
  'TIMEOUT': 'The device did not answer.',
};

String describeError(DeviceMessage message) {
  final text = deviceErrors[message.code] ?? 'Error: ${message.code}';
  final detail = message.detail;
  return detail == null || detail.isEmpty ? text : '$text ($detail)';
}
