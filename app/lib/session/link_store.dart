import 'package:shared_preferences/shared_preferences.dart';

class SavedLink {
  const SavedLink(this.deviceId, this.name);
  final String deviceId;
  final String name;
}

class LinkStore {
  static const String _id = 'lastBluetoothDevice';
  static const String _name = 'lastBluetoothName';

  static Future<SavedLink?> load() async {
    final preferences = SharedPreferencesAsync();
    final id = await preferences.getString(_id);
    if (id == null) return null;
    return SavedLink(id, await preferences.getString(_name) ?? 'Polkey');
  }

  static Future<void> save(SavedLink link) async {
    final preferences = SharedPreferencesAsync();
    await preferences.setString(_id, link.deviceId);
    await preferences.setString(_name, link.name);
  }
}
