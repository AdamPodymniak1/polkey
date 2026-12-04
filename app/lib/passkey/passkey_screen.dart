import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../platform/system_bridge.dart';
import '../session/device_session.dart';
import '../session/link_store.dart';
import '../session/models.dart';
import '../transport/ble_transport.dart';
import '../transport/nfc_transport.dart';
import '../transport/transport.dart';
import '../transport/usb_transport.dart';
import '../ui/ascii_field.dart';
import '../ui/common.dart';
import '../ui/connect_view.dart';
import '../webauthn/ctap.dart';
import '../webauthn/provider.dart';
import '../webauthn/rp.dart';

typedef AutoConnect = Future<void> Function(DeviceSession session, bool Function() wanted);

const int _bluetoothAttempts = 4;

Future<void> connectKnownKey(DeviceSession session, bool Function() wanted) async {
  final usb = await UsbTransport.list();
  if (!wanted()) return;
  if (usb.length == 1) {
    await session.attach(await SystemBridge.duringSystemDialog(() => UsbTransport.open(usb.first)));
    return;
  }
  final saved = await LinkStore.load();
  if (saved == null || !wanted()) return;
  if (saved.isNfc) {
    final transport = await NfcTransport.open();
    if (!wanted()) {
      await transport.close();
      return;
    }
    await session.attach(transport);
    return;
  }
  for (var attempt = 1;; attempt++) {
    try {
      final LineTransport transport = await SystemBridge.duringSystemDialog(
          () => BleTransport.connect(saved.deviceId, saved.name));
      if (!wanted()) {
        await transport.close();
        return;
      }
      await session.attach(transport);
      return;
    } on TransportException {
      if (attempt >= _bluetoothAttempts || !wanted()) rethrow;
      await Future<void>.delayed(const Duration(seconds: 1));
    }
  }
}

class PasskeyScreen extends StatefulWidget {
  const PasskeyScreen({
    super.key,
    required this.session,
    this.autoConnect = connectKnownKey,
    this.suffixList,
  });
  final DeviceSession session;
  final AutoConnect autoConnect;
  final Future<String> Function()? suffixList;

  @override
  State<PasskeyScreen> createState() => _PasskeyScreenState();
}

class _PasskeyScreenState extends State<PasskeyScreen> implements PasskeyUi {
  static const MethodChannel _channel = MethodChannel('polkey/passkey');

  final TextEditingController _pin = TextEditingController();
  PasskeyContext? _context;
  CreationRequest? _creation;
  AssertionRequest? _assertion;
  String _status = '';
  String? _failure;
  String _failureName = 'UnknownError';
  bool _running = false;
  bool _connecting = false;
  bool _closing = false;
  Completer<String?>? _pinRequest;
  int _retries = 0;
  Completer<int?>? _accountRequest;
  List<PasskeyAccount> _accounts = const [];

  DeviceSession get session => widget.session;

  @override
  void initState() {
    super.initState();
    session.addListener(_onSession);
    _load();
  }

  @override
  void dispose() {
    session.removeListener(_onSession);
    _pin.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    try {
      final request = await _channel.invokeMapMethod<String, dynamic>('request');
      if (!mounted) return;
      if (request == null || request['error'] != null) {
        throw PasskeyException('${request?['errorName'] ?? 'UnknownError'}',
            '${request?['error'] ?? 'No request was received.'}');
      }
      final options = jsonDecode(request['json'] as String) as Map<String, dynamic>;
      final creating = request['kind'] == 'create';
      final creation = creating ? CreationRequest(options) : null;
      final assertion = creating ? null : AssertionRequest(options);
      final text = await (widget.suffixList ??
          () => rootBundle.loadString('assets/public_suffix_list.txt'))();
      final target = PasskeyContext.fromRequest(request,
          creation?.requestedRpId ?? assertion?.requestedRpId, PublicSuffixList.parse(text));
      if (!mounted) return;
      setState(() {
        _creation = creation;
        _assertion = assertion;
        _context = target;
      });
      if (session.connected) {
        _onSession();
      } else {
        await _connect();
      }
    } on PasskeyException catch (error) {
      _fail(error.name, error.message);
    } on Object catch (error) {
      _fail('UnknownError', '$error');
    }
  }

  Future<void> _connect() async {
    if (_connecting || session.phase != SessionPhase.disconnected) return;
    setState(() => _connecting = true);
    try {
      await widget.autoConnect(session, () => mounted && !_closing);
    } on Object catch (error) {
      if (mounted) showNotice(context, '$error');
    } finally {
      if (mounted) setState(() => _connecting = false);
    }
  }

  void _onSession() {
    if (!mounted) return;
    if (session.phase == SessionPhase.disconnected) {
      _answerPin(null);
      _answerAccount(null);
    }
    setState(() {});
    if (session.connected && _context != null && !_running && _failure == null && !_closing) {
      _run();
    }
  }

  Future<void> _run() async {
    final context = _context!;
    _running = true;
    final client = CtapClient((request) => session.ctap(request, onKeepalive: (status) {
          if (status == 2) notice('Touch the key.');
        }));
    final provider = PasskeyProvider(client, this, pinOnly: session.isNfc);
    try {
      final creation = _creation;
      final response = creation != null
          ? await provider.create(creation, context)
          : await provider.get(_assertion!, context);
      if (_closing) return;
      _closing = true;
      unawaited(session.signalRemovable());
      await session.detach();
      await _channel.invokeMethod<void>('complete', {'json': jsonEncode(response)});
    } on PasskeyException catch (error) {
      _fail(error.name, error.message);
    } on CommandException catch (error) {
      _fail('NotAllowedError', error.message);
    } finally {
      _running = false;
    }
  }

  void _fail(String name, String message) {
    if (!mounted || _closing) return;
    _answerPin(null);
    _answerAccount(null);
    setState(() {
      _failure = message;
      _failureName = name;
    });
  }

  void _retry() {
    setState(() {
      _failure = null;
      _status = '';
    });
    if (session.connected) {
      _onSession();
    } else {
      _connect();
    }
  }

  Future<void> _close(String method, [Map<String, Object>? arguments]) async {
    if (_closing) return;
    _closing = true;
    _answerPin(null);
    _answerAccount(null);
    await session.cancelCtap();
    await session.detach();
    await _channel.invokeMethod<void>(method, arguments);
  }

  @override
  void notice(String text) {
    if (mounted) setState(() => _status = text);
  }

  @override
  Future<String?> askPin(int retries) {
    if (!mounted || _closing) return Future.value();
    final request = Completer<String?>();
    _pin.clear();
    setState(() {
      _pinRequest = request;
      _retries = retries;
      if (session.isNfc) _status = 'You can move the phone away while you type the PIN.';
    });
    if (session.isNfc) unawaited(session.signalRemovable());
    return request.future;
  }

  void _answerPin(String? pin) {
    final request = _pinRequest;
    if (request == null) return;
    _pinRequest = null;
    _pin.clear();
    request.complete(pin);
  }

  @override
  Future<int?> chooseAccount(List<PasskeyAccount> accounts) {
    if (!mounted || _closing) return Future.value();
    final request = Completer<int?>();
    setState(() {
      _accountRequest = request;
      _accounts = accounts;
    });
    return request.future;
  }

  void _answerAccount(int? index) {
    final request = _accountRequest;
    if (request == null) return;
    _accountRequest = null;
    request.complete(index);
  }

  void _submitPin() {
    if (_pin.text.isEmpty) return;
    final pin = _pin.text;
    _answerPin(pin);
    setState(() {});
  }

  List<Widget> _operation() {
    if (_pinRequest != null) {
      return [
        Text('Enter the PIN of the key ($_retries attempts left).'),
        SecureField(
            controller: _pin,
            label: 'PIN',
            secret: true,
            autofocus: true,
            onSubmitted: (_) => _submitPin()),
        const SizedBox(height: 12),
        FilledButton(onPressed: _submitPin, child: const Text('Continue')),
      ];
    }
    if (_accountRequest != null) {
      return [
        const Text('Choose an account.'),
        for (var i = 0; i < _accounts.length; i++)
          ListTile(
            leading: const Icon(Icons.person),
            title: Text(_accounts[i].displayName.isNotEmpty
                ? _accounts[i].displayName
                : _accounts[i].name.isNotEmpty ? _accounts[i].name : 'Account ${i + 1}'),
            subtitle: _accounts[i].name.isNotEmpty ? Text(_accounts[i].name) : null,
            onTap: () {
              _answerAccount(i);
              setState(() {});
            },
          ),
      ];
    }
    return [
      const LinearProgressIndicator(color: PolkeyColors.accent),
      const SizedBox(height: 16),
      Text(_status,
          style: const TextStyle(fontWeight: FontWeight.w700, color: PolkeyColors.text))
    ];
  }

  Widget _target(PasskeyContext request) {
    final source = request.packageName == null
        ? request.origin
        : 'app ${request.appName} (${request.packageName})';
    final busy = _failure == null &&
        _pinRequest == null &&
        _accountRequest == null &&
        (_connecting || (_running && session.connected));
    return Container(
      decoration: const BoxDecoration(
          border: Border(bottom: BorderSide(color: PolkeyColors.line))),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          SizedBox(height: 56, child: ExcludeSemantics(child: AsciiField(busy: busy))),
          Padding(
            padding: const EdgeInsets.fromLTRB(24, 4, 24, 16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(request.rpId,
                    style: const TextStyle(fontSize: 20, fontWeight: FontWeight.w700)),
                const SizedBox(height: 2),
                Text(
                    _creation != null ? '$source, account ${_creation!.userName}' : source,
                    style: const TextStyle(fontSize: 11, color: PolkeyColors.mute)),
              ],
            ),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final request = _context;
    final Widget body;
    if (_failure != null) {
      body = ListView(padding: const EdgeInsets.all(24), children: [
        Text(_failure!,
            style: const TextStyle(fontWeight: FontWeight.w700, color: PolkeyColors.bad)),
        const SizedBox(height: 16),
        if (request != null) FilledButton(onPressed: _retry, child: const Text('Try again')),
        TextButton(
            onPressed: () => _close('fail', {'name': _failureName, 'message': _failure!}),
            child: const Text('Close')),
      ]);
    } else if (request == null) {
      body = const Center(child: CircularProgressIndicator());
    } else if (session.phase == SessionPhase.pairing) {
      body = const Padding(
          padding: EdgeInsets.all(24),
          child: Text('This key is not paired with the app yet. Open Polkey, connect and '
              'compare the pairing code there first.'));
    } else if (!session.connected) {
      body = _connecting
          ? const Padding(
              padding: EdgeInsets.all(24),
              child: Column(children: [
                LinearProgressIndicator(),
                SizedBox(height: 16),
                Text('Connecting to the key. This can take a while over Bluetooth. Over NFC, '
                    'hold the key to the back of the phone.'),
              ]))
          : ConnectView(session: session, masthead: false);
    } else {
      final hint = session.linkHint;
      body = ListView(padding: const EdgeInsets.all(24), children: [
        if (hint != null && _pinRequest == null)
          Padding(
              padding: const EdgeInsets.only(bottom: 16),
              child: AlertStrip(hint, icon: Icons.nfc, color: PolkeyColors.bad)),
        ..._operation(),
      ]);
    }
    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) _close('cancel');
      },
      child: Scaffold(
        appBar: AppBar(
          title: Text(_creation != null ? 'Create a passkey' : 'Sign in with a passkey'),
          leading: IconButton(
              onPressed: () => _close('cancel'),
              icon: const Icon(Icons.close),
              tooltip: 'Cancel'),
        ),
        body: SafeArea(
          child: Column(children: [
            if (request != null) _target(request),
            Expanded(child: body),
          ]),
        ),
      ),
    );
  }
}
