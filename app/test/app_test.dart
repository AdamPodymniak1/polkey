import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:polkey/main.dart';
import 'package:polkey/session/device_session.dart';
import 'package:polkey/ui/home_screen.dart';

import 'fake_device.dart';

void main() {
  testWidgets('pairing, PIN, vault and lock screens follow the session', (tester) async {
    final pins = MemoryPinStore();
    final session = DeviceSession(pins);
    final device = FakeDevice(DeviceIdentity(), isBluetooth: true);
    device.onCommand = (command) {
      switch (command['cmd']) {
        case 'RESTART_SYSTEM':
          device.event('SYS', 'BOOT', {'pin_set': true});
        case 'VERIFY_PIN':
          device.event('SECURITY', 'PIN_OK', {'pin_change_required': false});
        case 'help':
          device.event('SYS', 'HELP_MENU', {
            'commands': ['BLE_STATUS'],
            'features': {'password_manager': true, 'user_auth': 'fingerprint'}
          });
        case 'LIST_PASS':
          device.event('PASS', 'LIST', {
            'items': [
              {'website': 'bank.example', 'login': 'bob', 'status': 'OK'}
            ]
          });
        case 'BLE_STATUS':
          device.event('BLE', 'STATUS', {
            'enabled': true,
            'running': true,
            'connected': true,
            'pairing': false,
            'bonds': 1
          });
      }
    };

    Future<void> drain() async {
      for (var i = 0; i < 8; i++) {
        await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 30)));
        await tester.pump(const Duration(milliseconds: 100));
      }
    }

    await tester.pumpWidget(PolkeyApp(session: session, home: HomeScreen(session: session)));
    await tester.runAsync(() => session.attach(device));
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 100)));
    await drain();
    expect(find.text('Codes match, pair'), findsOneWidget);

    await tester.tap(find.text('Codes match, pair'));
    await drain();
    expect(find.text('Enter the PIN'), findsOneWidget);

    await tester.enterText(find.byType(TextField), '1234');
    await tester.tap(find.text('Submit'));
    await drain();
    expect(find.text('bank.example'), findsOneWidget);
    expect(find.text('Polkey · Bluetooth'), findsOneWidget);

    await tester.tap(find.text('Settings'));
    await drain();
    expect(find.textContaining('paired devices: 1'), findsOneWidget);
    await tester.scrollUntilVisible(find.text('Factory reset (USB only)'), 300,
        scrollable: find.byType(Scrollable).first);
    final reset = tester.widget<OutlinedButton>(
        find.widgetWithText(OutlinedButton, 'Factory reset (USB only)'));
    expect(reset.onPressed, isNull);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 300)));
    await drain();
    expect(session.phase, SessionPhase.disconnected);
    expect(find.text('bank.example'), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });
}
