import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:universal_ble/universal_ble.dart';

import '../platform/system_bridge.dart';
import '../session/device_session.dart';
import '../session/link_store.dart';
import '../transport/ble_transport.dart';
import '../transport/nfc_transport.dart';
import '../transport/transport.dart';
import '../transport/usb_transport.dart';
import 'ascii_field.dart';
import 'common.dart';

class ConnectView extends StatefulWidget {
  const ConnectView({super.key, required this.session, this.masthead = true});
  final DeviceSession session;
  final bool masthead;

  @override
  State<ConnectView> createState() => _ConnectViewState();
}

class _ConnectViewState extends State<ConnectView> {
  List<UsbDeviceEntry> _usb = const [];
  bool _nfc = false;
  final Map<String, BleDevice> _found = {};
  StreamSubscription<BleDevice>? _scan;
  Timer? _scanTimer;
  bool _working = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _refreshUsb();
    _checkNfc();
  }

  Future<void> _checkNfc() async {
    final available = await NfcTransport.available();
    if (mounted) setState(() => _nfc = available);
  }

  @override
  void dispose() {
    _stopScan();
    super.dispose();
  }

  Future<void> _refreshUsb() async {
    try {
      final devices = await UsbTransport.list();
      if (mounted) setState(() => _usb = devices);
    } on Object catch (error) {
      if (mounted) setState(() => _error = 'USB is not available: $error');
    }
  }

  Future<void> _startScan() async {
    setState(() {
      _error = null;
      _found.clear();
    });
    try {
      await SystemBridge.duringSystemDialog(UniversalBle.requestPermissions);
      if (await UniversalBle.getBluetoothAvailabilityState() != AvailabilityState.poweredOn) {
        throw const TransportException('Turn Bluetooth on first.');
      }
      await _stopScan();
      _scan = UniversalBle.scanStream.listen((device) {
        final ours = device.services.any((s) => s.toLowerCase() == polkeyService);
        if (ours && mounted) setState(() => _found[device.deviceId] = device);
      });
      await UniversalBle.startScan();
      _scanTimer = Timer(const Duration(seconds: 20), () async {
        await _stopScan();
        if (mounted) setState(() {});
      });
      if (mounted) setState(() {});
    } on Object catch (error) {
      await _stopScan();
      if (mounted) setState(() => _error = '$error');
    }
  }

  Future<void> _stopScan() async {
    _scanTimer?.cancel();
    _scanTimer = null;
    final subscription = _scan;
    _scan = null;
    if (subscription == null) return;
    await subscription.cancel();
    try {
      await UniversalBle.stopScan();
    } on Object {
      return;
    }
  }

  Future<void> _connect(Future<LineTransport> Function() open, {SavedLink? remember}) async {
    if (_working) return;
    setState(() {
      _working = true;
      _error = null;
    });
    try {
      await _stopScan();
      final transport = await SystemBridge.duringSystemDialog(open);
      await widget.session.attach(transport);
      if (remember != null) {
        try {
          await LinkStore.save(remember);
        } on Object {
          return;
        }
      }
    } on Object catch (error) {
      if (mounted) setState(() => _error = '$error');
    } finally {
      if (mounted) setState(() => _working = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final failure = _error ?? widget.session.failure;
    final connecting = _working || widget.session.phase == SessionPhase.connecting;
    return ListView(
      padding: const EdgeInsets.only(bottom: 8),
      children: [
        if (widget.masthead) Masthead(busy: connecting || _scan != null),
        if (connecting) const LinearProgressIndicator(color: PolkeyColors.accent),
        const SizedBox(height: 6),
        if (failure != null)
          AlertStrip(failure, icon: Icons.error_outline, color: PolkeyColors.bad),
        SectionCard(
          title: 'USB',
          trailing: IconButton(
              onPressed: _refreshUsb, icon: const Icon(Icons.refresh), tooltip: 'Refresh'),
          children: [
            if (_usb.isEmpty) const Text('Plug the key into the phone with a USB OTG cable.'),
            for (final device in _usb)
              ListTile(
                leading: const Icon(Icons.usb),
                title: Text(device.name),
                enabled: !_working,
                onTap: () => _connect(() => UsbTransport.open(device)),
              ),
          ],
        ),
        if (_nfc)
          SectionCard(
            title: 'NFC',
            children: [
              const Text('The key needs an NFC reader module (PN532). Press the button below and hold '
                  'the key to the back of the phone. Keep it there until the operation ends, '
                  'also while you type the PIN.'),
              const SizedBox(height: 8),
              FilledButton.tonal(
                onPressed: _working
                    ? null
                    : () => _connect(NfcTransport.open,
                        remember: const SavedLink(SavedLink.nfcId, 'NFC')),
                child: const Text('Connect over NFC'),
              ),
            ],
          ),
        SectionCard(
          title: 'Bluetooth',
          trailing: IconButton(
              onPressed: _working ? null : _startScan,
              icon: const Icon(Icons.search),
              tooltip: 'Search'),
          children: [
            const Text('Bluetooth has to be enabled on the key. To pair a new phone, open the '
                'pairing window on the key first (BLE button on GPIO15 held for 3 s, or the settings over USB) '
                'and type the code from its screen.'),
            if (_scan != null)
              const Padding(
                  padding: EdgeInsets.only(top: 8), child: LinearProgressIndicator()),
            for (final device in _found.values)
              ListTile(
                leading: const Icon(Icons.bluetooth),
                title: Text(device.name?.isNotEmpty == true ? device.name! : 'Polkey'),
                subtitle: Text(device.deviceId),
                enabled: !_working,
                onTap: () {
                  final name = device.name?.isNotEmpty == true ? device.name! : 'Polkey';
                  _connect(() => BleTransport.connect(device.deviceId, name),
                      remember: SavedLink(device.deviceId, name));
                },
              ),
          ],
        ),
      ],
    );
  }
}
