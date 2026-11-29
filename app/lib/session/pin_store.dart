import 'package:shared_preferences/shared_preferences.dart';

abstract class PinStore {
  Future<String?> load();
  Future<void> save(String identity);
  Future<void> clear();
}

class PreferencesPinStore implements PinStore {
  static const String _key = 'pinnedDevice';

  @override
  Future<String?> load() => SharedPreferencesAsync().getString(_key);

  @override
  Future<void> save(String identity) => SharedPreferencesAsync().setString(_key, identity);

  @override
  Future<void> clear() => SharedPreferencesAsync().remove(_key);
}
