import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../session/device_session.dart';
import 'auth_views.dart';
import 'common.dart';
import 'connect_view.dart';
import 'console_screen.dart';
import 'settings_tab.dart';
import 'totp_tab.dart';
import 'vault_tab.dart';

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key, required this.session});
  final DeviceSession session;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  StreamSubscription<String>? _notices;
  SessionPhase _phase = SessionPhase.disconnected;
  int _tab = 0;

  DeviceSession get session => widget.session;

  @override
  void initState() {
    super.initState();
    session.addListener(_onSession);
    _notices = session.notices.listen((text) {
      if (mounted) showNotice(context, text);
    });
  }

  @override
  void dispose() {
    session.removeListener(_onSession);
    _notices?.cancel();
    super.dispose();
  }

  void _onSession() {
    final next = session.phase;
    if (next != _phase) {
      if (_phase == SessionPhase.ready) {
        Navigator.of(context).popUntil((route) => route.isFirst);
      }
      _phase = next;
      if (next == SessionPhase.ready) _tab = 0;
    }
    setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    final ready = session.phase == SessionPhase.ready;
    final tabs = <(String, IconData, Widget)>[
      ('Vault', Icons.key, VaultTab(session: session)),
      if (session.features.passwordManager) ('TOTP', Icons.timer, TotpTab(session: session)),
      ('Settings', Icons.settings, SettingsTab(session: session)),
    ];
    final selected = _tab < tabs.length ? _tab : 0;

    final Widget body = switch (session.phase) {
      SessionPhase.disconnected || SessionPhase.connecting => ConnectView(session: session),
      SessionPhase.pairing => PairingView(session: session),
      SessionPhase.pin || SessionPhase.newPin => PinView(session: session),
      SessionPhase.ready => session.pinChangeRequired
          ? Center(
              child: FilledButton(
                  onPressed: () => changePinDialog(context, session),
                  child: const Text('PIN change required. Change PIN')))
          : tabs[selected].$3,
    };

    return Scaffold(
      appBar: AppBar(
        title: Text(session.phase == SessionPhase.disconnected
            ? 'Polkey'
            : 'Polkey · ${session.isNfc ? 'NFC' : session.isBluetooth ? 'Bluetooth' : 'USB'}'),
        actions: [
          if (session.phase != SessionPhase.disconnected &&
              session.phase != SessionPhase.connecting) ...[
            IconButton(
              icon: const Icon(Icons.terminal),
              tooltip: 'Terminal',
              onPressed: () => Navigator.push(context,
                  MaterialPageRoute<void>(builder: (_) => ConsoleScreen(session: session))),
            ),
            IconButton(
              icon: const Icon(Icons.lock),
              tooltip: 'Lock and disconnect',
              onPressed: session.detach,
            ),
          ],
        ],
      ),
      body: SafeArea(
        child: Column(
          children: [
            if (session.touchPrompt != null) AlertStrip(session.touchPrompt!),
            if (session.linkHint != null)
              AlertStrip(session.linkHint!, icon: Icons.nfc, color: PolkeyColors.bad),
            Expanded(
              child: Reveal(
                key: ValueKey((session.phase, ready ? selected : 0)),
                child: body,
              ),
            ),
          ],
        ),
      ),
      bottomNavigationBar: ready && !session.pinChangeRequired
          ? NavigationBar(
              selectedIndex: selected,
              onDestinationSelected: (index) {
                setState(() => _tab = index);
                if (index == 0) session.refreshVault();
              },
              destinations: [
                for (final tab in tabs) NavigationDestination(icon: Icon(tab.$2), label: tab.$1),
              ],
            )
          : null,
    );
  }
}
