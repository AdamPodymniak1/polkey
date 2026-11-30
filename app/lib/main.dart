import 'package:material_ui/material_ui.dart';

import 'autofill/autofill_screen.dart';
import 'passkey/passkey_screen.dart';
import 'session/device_session.dart';
import 'session/lifecycle_lock.dart';
import 'session/pin_store.dart';
import 'ui/common.dart';
import 'ui/home_screen.dart';

void main() {
  final session = DeviceSession(PreferencesPinStore());
  runApp(PolkeyApp(session: session, home: HomeScreen(session: session)));
}

@pragma('vm:entry-point')
void autofillMain() {
  WidgetsFlutterBinding.ensureInitialized();
  final session = DeviceSession(PreferencesPinStore());
  runApp(PolkeyApp(session: session, home: AutofillScreen(session: session)));
}

@pragma('vm:entry-point')
void passkeyMain() {
  WidgetsFlutterBinding.ensureInitialized();
  final session = DeviceSession(PreferencesPinStore());
  runApp(PolkeyApp(session: session, home: PasskeyScreen(session: session)));
}

class PolkeyApp extends StatelessWidget {
  const PolkeyApp({super.key, required this.session, required this.home});
  final DeviceSession session;
  final Widget home;

  @override
  Widget build(BuildContext context) {
    return LifecycleLock(
      session: session,
      child: MaterialApp(
        title: 'Polkey',
        debugShowCheckedModeBanner: false,
        theme: polkeyTheme(),
        home: home,
      ),
    );
  }
}
