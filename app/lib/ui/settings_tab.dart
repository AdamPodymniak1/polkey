import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../platform/system_bridge.dart';
import '../session/device_session.dart';
import 'common.dart';

const Map<int, String> algorithms = {
  -7: 'ES256 (P-256)',
  -8: 'EdDSA (Ed25519)',
  -257: 'RS256 (RSA)',
  -48: 'ML-DSA-44 (PQC)',
  -49: 'ML-DSA-65 (PQC)',
  -50: 'ML-DSA-87 (PQC)',
};

Future<void> changePinDialog(BuildContext context, DeviceSession session) async {
  final values = await askFields(context, 'Change PIN', const [
    FormEntry('Current PIN', secret: true),
    FormEntry('New PIN', secret: true),
    FormEntry('Repeat new PIN', secret: true),
  ], action: 'Update');
  if (values == null || !context.mounted) return;
  if (values[0].isEmpty || values[1].isEmpty) {
    showNotice(context, 'Both PINs are required.');
  } else if (values[1] != values[2]) {
    showNotice(context, 'The new PINs do not match.');
  } else {
    await session.changePin(values[0], values[1]);
  }
}

class SettingsTab extends StatefulWidget {
  const SettingsTab({super.key, required this.session});
  final DeviceSession session;

  @override
  State<SettingsTab> createState() => _SettingsTabState();
}

class _SettingsTabState extends State<SettingsTab> {
  int _algorithm = -7;
  bool _overwrite = false;
  double? _progress;
  bool _autofill = false;
  PasskeyProviderState _passkeys = PasskeyProviderState.unsupported;

  DeviceSession get session => widget.session;

  @override
  void initState() {
    super.initState();
    if (session.features.bluetooth) session.send({'cmd': 'BLE_STATUS'});
    _checkAutofill();
    _checkPasskeys();
  }

  Future<void> _checkPasskeys() async {
    PasskeyProviderState state;
    try {
      state = await SystemBridge.passkeyProviderState();
    } on MissingPluginException {
      return;
    } on Object {
      state = PasskeyProviderState.unknown;
    }
    if (mounted) setState(() => _passkeys = state);
  }

  Widget _passkeyCard() {
    return SectionCard(title: 'Passkeys on this phone', children: [
      Text(switch (_passkeys) {
        PasskeyProviderState.enabled =>
          'Polkey is an enabled passkey provider. Supported browsers can register and sign in '
              'with the key over USB, Bluetooth or NFC.',
        PasskeyProviderState.disabled =>
          'Enable Polkey as a passkey provider to use the key for passkeys in supported browsers.',
        _ => 'Make sure Polkey is enabled as a passkey provider in the system settings. This '
            'phone does not tell the app whether it is.',
      }),
      const SizedBox(height: 8),
      FilledButton.tonal(
          onPressed: () async {
            try {
              await SystemBridge.openPasskeySettings();
            } on Object catch (error) {
              _report('$error');
            }
          },
          child: const Text('Passkey provider settings')),
      TextButton(onPressed: _checkPasskeys, child: const Text('Check again')),
    ]);
  }

  Future<void> _checkAutofill() async {
    try {
      final enabled = await SystemBridge.autofillEnabled();
      if (mounted) setState(() => _autofill = enabled);
    } on Object {
      return;
    }
  }

  void _report(String text) {
    if (mounted) showNotice(context, text);
  }

  void _setProgress(double? value) {
    if (mounted) setState(() => _progress = value);
  }

  Future<void> _export() async {
    final values = await askFields(context, 'Encrypted backup', const [
      FormEntry('Backup passphrase (min 8 characters, not your PIN)', secret: true),
      FormEntry('Repeat passphrase', secret: true),
    ], action: 'Export');
    if (values == null) return;
    if (values[0].length < 8 || values[0] != values[1]) {
      _report('The passphrase needs at least 8 characters and has to match.');
      return;
    }
    _setProgress(0);
    try {
      final archive =
          await session.exportBackup(values[0], onProgress: (v) => _setProgress(v));
      final stamp = DateTime.now().toUtc().toIso8601String().replaceAll(RegExp(r'[:.]'), '-');
      final saved = await SystemBridge.saveText('vault-backup-$stamp.vbk', archive);
      _report(saved ? 'Backup saved.' : 'Backup was not saved.');
    } on Object catch (error) {
      _report('$error');
    } finally {
      _setProgress(null);
    }
  }

  Future<void> _import() async {
    try {
      final archive = await SystemBridge.openText();
      if (archive == null || !mounted) return;
      final values = await askFields(context, 'Restore backup',
          const [FormEntry('Backup passphrase', secret: true)],
          action: 'Restore',
          hint: _overwrite
              ? 'Existing entries that match the backup will be overwritten.'
              : 'Existing entries are skipped.');
      if (values == null || values[0].isEmpty) return;
      _setProgress(0);
      _report(await session.importBackup(archive, values[0],
          overwrite: _overwrite, onProgress: (v) => _setProgress(v)));
      await session.refreshVault();
    } on Object catch (error) {
      _report('$error');
    } finally {
      _setProgress(null);
    }
  }

  Future<void> _dangerous(String title, String text, String command, {bool danger = true}) async {
    if (await confirmAction(context, title, text, action: title, danger: danger)) {
      await session.send({'cmd': command});
    }
  }

  @override
  Widget build(BuildContext context) {
    final bluetooth = session.bluetooth;
    return ListView(
      padding: const EdgeInsets.symmetric(vertical: 6),
      children: [
        if (_passkeys != PasskeyProviderState.unsupported) _passkeyCard(),
        SectionCard(title: 'Default algorithm', children: [
          DropdownButtonFormField<int>(
            initialValue: _algorithm,
            items: [
              for (final entry in algorithms.entries)
                DropdownMenuItem(value: entry.key, child: Text(entry.value)),
            ],
            onChanged: (value) => setState(() => _algorithm = value ?? -7),
          ),
          const SizedBox(height: 8),
          FilledButton.tonal(
              onPressed: () => session.send({'cmd': 'UPDATE_SETTINGS', 'algId': _algorithm}),
              child: const Text('Apply')),
        ]),
        if (session.features.bluetooth)
          SectionCard(
            title: 'Bluetooth on the key',
            trailing: IconButton(
                onPressed: () => session.send({'cmd': 'BLE_STATUS'}),
                icon: const Icon(Icons.refresh),
                tooltip: 'Refresh'),
            children: [
              Text(bluetooth == null
                  ? 'Status unknown.'
                  : !bluetooth.enabled
                      ? 'Disabled.'
                      : bluetooth.running
                          ? 'Enabled, paired devices: ${bluetooth.bonds}'
                              '${bluetooth.pairing ? ', pairing open' : ''}.'
                          : 'Enabled but not running.'),
              if (session.blePasskey != null)
                Text('Pairing code: ${session.blePasskey}',
                    style: const TextStyle(
                      fontSize: 22, fontWeight: FontWeight.w700, color: PolkeyColors.accent)),
              const SizedBox(height: 8),
              Wrap(spacing: 8, runSpacing: 8, children: [
                if (bluetooth?.enabled != true)
                  FilledButton.tonal(
                      onPressed: () => _dangerous('Enable',
                          'Enable Bluetooth? The key restarts.', 'BLE_ENABLE',
                          danger: false),
                      child: const Text('Enable')),
                if (bluetooth?.enabled == true) ...[
                  FilledButton.tonal(
                      onPressed: () => _dangerous(
                          'Pair',
                          'Open pairing for 60 seconds?'
                              '${session.isBluetooth ? ' This connection will be closed.' : ''}',
                          'BLE_PAIR',
                          danger: false),
                      child: const Text('Pair new device')),
                  OutlinedButton(
                      style: dangerButtonStyle(),
                      onPressed: () => _dangerous(
                          'Forget',
                          'Remove all Bluetooth pairings on the key?'
                              '${session.isBluetooth ? ' This phone will be disconnected.' : ''}',
                          'BLE_FORGET'),
                      child: const Text('Forget all')),
                  OutlinedButton(
                      style: dangerButtonStyle(),
                      onPressed: () => _dangerous(
                          'Disable',
                          'Disable Bluetooth and remove pairings? The key restarts.',
                          'BLE_DISABLE'),
                      child: const Text('Disable')),
                ],
              ]),
            ],
          ),
        if (session.features.passwordManager)
          SectionCard(title: 'Password filling on this phone', children: [
            Text(_autofill
                ? 'Polkey is the active autofill service. It fills HTTPS pages in supported '
                    'browsers.'
                : 'Make Polkey the autofill service to fill passwords in supported browsers.'),
            const SizedBox(height: 8),
            FilledButton.tonal(
                onPressed: SystemBridge.openAutofillSettings,
                child: const Text('Autofill settings')),
          ]),
        SectionCard(title: 'Diagnostics', children: [
          if (session.diagnostics != null) Text(session.diagnostics!),
          FilledButton.tonal(
              onPressed: () => session.send({'cmd': 'RUN_DIAGNOSTICS'}),
              child: const Text('Run diagnostics')),
        ]),
        SectionCard(title: 'PIN', children: [
          FilledButton.tonal(
              onPressed: () => changePinDialog(context, session),
              child: const Text('Change PIN')),
        ]),
        SectionCard(title: 'Backup and restore', children: [
          const Text('Passkeys are bound to the hardware and are not included in backups.'),
          const SizedBox(height: 8),
          if (_progress != null) LinearProgressIndicator(value: _progress),
          FilledButton.tonal(
              onPressed: _progress == null ? _export : null,
              child: const Text('Save encrypted backup')),
          CheckboxListTile(
            contentPadding: EdgeInsets.zero,
            value: _overwrite,
            onChanged: (value) => setState(() => _overwrite = value ?? false),
            title: const Text('Overwrite entries with the same site and login'),
          ),
          FilledButton.tonal(
              onPressed: _progress == null ? _import : null,
              child: const Text('Restore from file')),
        ]),
        SectionCard(title: 'Administration', children: [
          if (session.features.fingerprint)
            FilledButton.tonal(
                onPressed: () {
                  showNotice(context, 'Place the finger on the sensor.');
                  session.send({'cmd': 'ENROLL_FINGER'});
                },
                child: const Text('Enroll new fingerprint')),
          const SizedBox(height: 8),
          OutlinedButton(
              style: dangerButtonStyle(),
              onPressed: () => _dangerous('Purge',
                  'Permanently purge the storage vault?', 'PURGE_STORAGE'),
              child: const Text('Purge password vault')),
          const SizedBox(height: 8),
          OutlinedButton(
              style: dangerButtonStyle(),
              onPressed: session.isWireless
                  ? null
                  : () => _dangerous(
                      'Factory reset',
                      'This wipes ALL data and fingerprints.',
                      'FACTORY_RESET'),
              child: Text(session.isWireless
                  ? 'Factory reset (USB only)'
                  : 'Factory reset (wipe all)')),
        ]),
      ],
    );
  }
}
