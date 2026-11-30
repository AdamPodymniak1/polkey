import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../platform/system_bridge.dart';
import '../session/device_session.dart';
import '../session/models.dart';
import 'common.dart';

class VaultTab extends StatefulWidget {
  const VaultTab({super.key, required this.session});
  final DeviceSession session;

  @override
  State<VaultTab> createState() => _VaultTabState();
}

class _VaultTabState extends State<VaultTab> {
  String _filter = '';

  DeviceSession get session => widget.session;

  Future<void> _add() async {
    final values = await askFields(context, 'New password', const [
      FormEntry('Site'),
      FormEntry('Login'),
      FormEntry('Password (empty = generate)', secret: true),
    ], action: 'Save');
    if (values == null || !mounted) return;
    final site = values[0].trim();
    final login = values[1].trim();
    if (site.isEmpty || login.isEmpty) {
      showNotice(context, 'Site and login are required.');
      return;
    }
    await session.savePassword(site, login, values[2]);
  }

  Future<void> _update(PasswordEntry entry) async {
    final values = await askFields(
      context,
      'Update ${entry.site}',
      const [FormEntry('New password (empty = generate)', secret: true)],
      action: 'Update',
      hint: entry.login,
    );
    if (values != null) await session.updatePassword(entry, values[0]);
  }

  Future<void> _delete(PasswordEntry entry) async {
    if (await confirmAction(context, 'Delete',
        "Permanently delete '${entry.site} (${entry.login})'?",
        action: 'Delete', danger: true)) {
      await session.deletePassword(entry);
    }
  }

  Future<void> _copy(PasswordEntry entry) async {
    try {
      final password = await session.requestPassword(entry.site, entry.login, reveal: false);
      await SystemBridge.copySecret(password);
      if (mounted) showNotice(context, 'Password copied. The clipboard is cleared in 30 s.');
    } on CommandException catch (error) {
      if (mounted) showNotice(context, error.message);
    }
  }

  Future<void> _show(PasswordEntry entry) async {
    if (!await confirmAction(
        context,
        'Security warning',
        "Displaying passwords in plain text is dangerous. Anyone looking at the screen could "
            "read it. Show the password for '${entry.site} (${entry.login})'?",
        action: 'Show', danger: true)) {
      return;
    }
    try {
      final password = await session.requestPassword(entry.site, entry.login, reveal: true);
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (context) => _RevealedPassword(session, entry, password),
      );
    } on CommandException catch (error) {
      if (mounted) showNotice(context, error.message);
    }
  }

  Future<void> _deletePasskey(String site) async {
    if (await confirmAction(context, 'Delete passkey',
        "Permanently delete the passkeys for '$site'?", action: 'Delete', danger: true)) {
      await session.deletePasskey(site);
    }
  }

  @override
  Widget build(BuildContext context) {
    final stats = session.stats;
    final needle = _filter.toLowerCase();
    final entries = session.passwords
        .where((e) => '${e.site} ${e.login}'.toLowerCase().contains(needle))
        .toList();
    return RefreshIndicator(
      onRefresh: session.refreshVault,
      child: ListView(
        padding: const EdgeInsets.symmetric(vertical: 6),
        children: [
          if (stats != null)
            SectionCard(title: 'Storage usage', children: [
              LinearProgressIndicator(
                  minHeight: 8,
                  color: PolkeyColors.accent,
                  value: (stats.percent / 100).clamp(0, 1).toDouble()),
              const SizedBox(height: 8),
              Text('Used ${stats.percent}% (${stats.used ~/ 1024} KB), '
                  'free ${stats.free ~/ 1024} KB'),
              Text('Passwords: ${stats.passwords}, passkeys: ${stats.passkeys}'),
            ]),
          if (session.features.passwordManager)
            SectionCard(
              title: 'Passwords',
              trailing: IconButton(
                  onPressed: _add, icon: const Icon(Icons.add), tooltip: 'Add password'),
              children: [
                TextField(
                  autocorrect: false,
                  onChanged: (value) => setState(() => _filter = value),
                  decoration: const InputDecoration(
                      prefixIcon: Icon(Icons.search), labelText: 'Search'),
                ),
                if (entries.isEmpty)
                  const Padding(padding: EdgeInsets.all(12), child: Text('No items found.')),
                for (final entry in entries)
                  ListTile(
                    contentPadding: EdgeInsets.zero,
                    leading: LetterAvatar(entry.site),
                    title: Text(entry.site),
                    subtitle: Text(entry.weak ? '${entry.login}  ·  WEAK' : entry.login),
                    onTap: () => _copy(entry),
                    trailing: PopupMenuButton<String>(
                      onSelected: (action) {
                        switch (action) {
                          case 'copy':
                            _copy(entry);
                          case 'show':
                            _show(entry);
                          case 'update':
                            _update(entry);
                          case 'delete':
                            _delete(entry);
                        }
                      },
                      itemBuilder: (_) => const [
                        PopupMenuItem(value: 'copy', child: Text('Copy password')),
                        PopupMenuItem(value: 'show', child: Text('Show password')),
                        PopupMenuItem(value: 'update', child: Text('Update')),
                        PopupMenuItem(value: 'delete', child: Text('Delete')),
                      ],
                    ),
                  ),
              ],
            ),
          SectionCard(
            title: 'FIDO2 passkeys',
            children: [
              if (session.passkeysUsed != null && session.passkeysFree != null)
                Text('Discoverable credentials: ${session.passkeysUsed} used / '
                    '${session.passkeysFree} free'),
              const Text('Not included in encrypted backups, register a second key per site.',
                  style: TextStyle(fontSize: 11, color: PolkeyColors.mute)),
              if (session.passkeys.isEmpty)
                const Padding(padding: EdgeInsets.all(12), child: Text('No items found.')),
              for (final site in session.passkeys)
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  leading: LetterAvatar(site),
                  title: Text(site),
                  trailing: IconButton(
                      onPressed: () => _deletePasskey(site),
                      icon: const Icon(Icons.delete_outline),
                      tooltip: 'Delete'),
                ),
            ],
          ),
        ],
      ),
    );
  }
}

class _RevealedPassword extends StatefulWidget {
  const _RevealedPassword(this.session, this.entry, this.password);
  final DeviceSession session;
  final PasswordEntry entry;
  final String password;

  @override
  State<_RevealedPassword> createState() => _RevealedPasswordState();
}

class _RevealedPasswordState extends State<_RevealedPassword> {
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _timer = Timer(const Duration(seconds: 30), _close);
    widget.session.addListener(_onSession);
  }

  void _onSession() {
    if (widget.session.phase != SessionPhase.ready) _close();
  }

  void _close() {
    if (mounted && ModalRoute.of(context)?.isCurrent == true) Navigator.pop(context);
  }

  @override
  void dispose() {
    _timer?.cancel();
    widget.session.removeListener(_onSession);
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text('${widget.entry.site} (${widget.entry.login})'),
      content: Text(widget.password,
          style: const TextStyle(
              fontSize: 18, fontWeight: FontWeight.w700, color: PolkeyColors.accent)),
      actions: [
        TextButton(
          onPressed: () async {
            await SystemBridge.copySecret(widget.password);
            _close();
          },
          child: const Text('Copy'),
        ),
        FilledButton(onPressed: _close, child: const Text('Close')),
      ],
    );
  }
}
