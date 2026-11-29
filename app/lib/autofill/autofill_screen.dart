import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../session/device_session.dart';
import '../session/models.dart';
import '../ui/auth_views.dart';
import '../ui/common.dart';
import '../ui/connect_view.dart';

class AutofillScreen extends StatefulWidget {
  const AutofillScreen({super.key, required this.session});
  final DeviceSession session;

  @override
  State<AutofillScreen> createState() => _AutofillScreenState();
}

class _AutofillScreenState extends State<AutofillScreen> {
  static const MethodChannel _channel = MethodChannel('polkey/autofill');

  final TextEditingController _login = TextEditingController();
  StreamSubscription<String>? _notices;
  String? _site;
  List<PasswordEntry>? _entries;
  bool _working = false;
  bool _loading = false;
  bool _loadFailed = false;

  DeviceSession get session => widget.session;

  @override
  void initState() {
    super.initState();
    session.addListener(_onSession);
    _notices = session.notices.listen((text) {
      if (mounted) showNotice(context, text);
    });
    _readRequest();
  }

  Future<void> _readRequest() async {
    final request = await _channel.invokeMapMethod<String, dynamic>('request');
    if (!mounted) return;
    setState(() {
      _site = request?['site'] as String?;
      _login.text = (request?['username'] as String?) ?? '';
    });
    _onSession();
  }

  @override
  void dispose() {
    session.removeListener(_onSession);
    _notices?.cancel();
    _login.dispose();
    super.dispose();
  }

  void _onSession() {
    if (!mounted) return;
    if (session.phase != SessionPhase.ready) {
      _entries = null;
      _loadFailed = false;
    }
    if (session.phase == SessionPhase.ready &&
        !session.pinChangeRequired &&
        _site != null &&
        _entries == null &&
        !_loading &&
        !_loadFailed) {
      _load();
    }
    setState(() {});
  }

  Future<void> _load() async {
    _loading = true;
    try {
      final all = await session.listPasswords();
      if (mounted) setState(() => _entries = all.where((e) => e.site == _site).toList());
    } on CommandException catch (error) {
      if (mounted) {
        setState(() => _loadFailed = true);
        showNotice(context, error.message);
      }
    } finally {
      _loading = false;
    }
  }

  Future<void> _fill(String login, Future<String> Function() fetch) async {
    if (_working) return;
    setState(() => _working = true);
    try {
      final password = await fetch();
      await session.detach();
      await _channel.invokeMethod<void>('complete', {'login': login, 'password': password});
    } on CommandException catch (error) {
      if (mounted) showNotice(context, error.message);
    } finally {
      if (mounted) setState(() => _working = false);
    }
  }

  Future<void> _cancel() async {
    await session.detach();
    await _channel.invokeMethod<void>('cancel');
  }

  Widget _picker() {
    final entries = _entries;
    if (_loadFailed) {
      return Center(
        child: FilledButton(
          onPressed: () {
            _loadFailed = false;
            _onSession();
          },
          child: const Text('Could not read the vault. Try again'),
        ),
      );
    }
    if (entries == null) return const Center(child: CircularProgressIndicator());
    return ListView(
      padding: const EdgeInsets.all(12),
      children: [
        if (_working) const LinearProgressIndicator(),
        for (final entry in entries)
          ListTile(
            leading: LetterAvatar(entry.site),
            title: Text(entry.login),
            subtitle: const Text('Fill, then confirm on the key'),
            onTap: () => _fill(entry.login,
                () => session.requestPassword(entry.site, entry.login, reveal: false)),
          ),
        if (entries.isEmpty)
          const Padding(
              padding: EdgeInsets.all(8), child: Text('No saved password for this site.')),
        const Divider(),
        SecureField(controller: _login, label: 'Login for a new password'),
        const SizedBox(height: 8),
        FilledButton.tonal(
          onPressed: () {
            final login = _login.text.trim();
            if (login.isEmpty) {
              showNotice(context, 'Enter the login.');
            } else if (entries.any((e) => e.login == login)) {
              showNotice(context, 'A password for this login exists already.');
            } else {
              _fill(login, () => session.generatePassword(_site!, login));
            }
          },
          child: const Text('Generate, save and fill'),
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final Widget body = switch (session.phase) {
      SessionPhase.disconnected || SessionPhase.connecting => ConnectView(session: session),
      SessionPhase.pairing => const Padding(
          padding: EdgeInsets.all(24),
          child: Text('This key is not paired with the app yet. Open Polkey, connect and '
              'compare the pairing code there first.')),
      SessionPhase.pin => PinView(session: session),
      SessionPhase.newPin => const Padding(
          padding: EdgeInsets.all(24),
          child: Text('This key has no PIN yet. Set it up in the Polkey app first.')),
      SessionPhase.ready => session.pinChangeRequired
          ? const Padding(
              padding: EdgeInsets.all(24),
              child: Text('The key requires a PIN change. Do it in the Polkey app.'))
          : _picker(),
    };
    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) _cancel();
      },
      child: Scaffold(
        appBar: AppBar(
          title: Text(_site ?? 'Polkey'),
          leading:
              IconButton(onPressed: _cancel, icon: const Icon(Icons.close), tooltip: 'Cancel'),
        ),
        body: SafeArea(
          child: Column(children: [
            if (session.touchPrompt != null)
              ListTile(
                  leading: const Icon(Icons.fingerprint), title: Text(session.touchPrompt!)),
            Expanded(child: body),
          ]),
        ),
      ),
    );
  }
}
