import 'package:material_ui/material_ui.dart';

import '../session/device_session.dart';
import 'ascii_field.dart';
import 'common.dart';

class PairingView extends StatelessWidget {
  const PairingView({super.key, required this.session});
  final DeviceSession session;

  @override
  Widget build(BuildContext context) {
    return ListView(
      children: [
        const Masthead(busy: true, kicker: 'pairing'),
        Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                session.identityChanged
                    ? 'WARNING: this is not the device paired before. This is expected only after '
                        'a factory reset or with a different device. Compare the code with the '
                        'one on the device screen.'
                    : 'New device. Compare this code with the one on the device screen before '
                        'pairing.',
                style: TextStyle(
                    color: session.identityChanged ? PolkeyColors.bad : PolkeyColors.soft),
              ),
              const SizedBox(height: 24),
              PairingCode(session.pairingCode ?? ''),
              const SizedBox(height: 24),
              FilledButton(
                  onPressed: session.confirmPairing, child: const Text('Codes match, pair')),
              const SizedBox(height: 4),
              TextButton(onPressed: session.rejectPairing, child: const Text('Cancel')),
            ],
          ),
        ),
      ],
    );
  }
}

class PinView extends StatefulWidget {
  const PinView({super.key, required this.session});
  final DeviceSession session;

  @override
  State<PinView> createState() => _PinViewState();
}

class _PinViewState extends State<PinView> {
  final TextEditingController _pin = TextEditingController();
  final TextEditingController _repeat = TextEditingController();

  @override
  void dispose() {
    _pin.dispose();
    _repeat.dispose();
    super.dispose();
  }

  void _submit() {
    final creating = widget.session.phase == SessionPhase.newPin;
    if (_pin.text.isEmpty) return;
    if (creating) {
      if (_pin.text != _repeat.text) {
        showNotice(context, 'The PINs do not match.');
        return;
      }
      widget.session.createPin(_pin.text);
    } else {
      widget.session.verifyPin(_pin.text);
    }
    _pin.clear();
    _repeat.clear();
  }

  @override
  Widget build(BuildContext context) {
    final session = widget.session;
    final creating = session.phase == SessionPhase.newPin;
    final blocked = creating && session.isBluetooth;
    return ListView(
      padding: const EdgeInsets.all(24),
      children: [
        const Padding(
            padding: EdgeInsets.only(bottom: 24), child: Masthead(kicker: 'locked')),
        if (session.storageTampered)
          const Padding(
            padding: EdgeInsets.only(bottom: 16),
            child: Text('Storage was modified outside the device. Only a factory reset is '
                'possible (over USB).'),
          ),
        if (session.storageTampered && !session.isBluetooth)
          OutlinedButton(
            style: dangerButtonStyle(),
            onPressed: () async {
              if (await confirmAction(context, 'Factory reset',
                  'This wipes ALL data and fingerprints.', action: 'Wipe', danger: true)) {
                await session.send({'cmd': 'FACTORY_RESET'});
              }
            },
            child: const Text('Factory reset'),
          ),
        if (!session.storageTampered && blocked)
          const Text('This key has no PIN yet. Connect it over USB to create one.'),
        if (!session.storageTampered && !blocked) ...[
          Text(creating ? 'Create a new PIN' : 'Enter the PIN',
              style: Theme.of(context).textTheme.titleLarge),
          const SizedBox(height: 16),
          SecureField(
              controller: _pin,
              label: 'PIN',
              secret: true,
              autofocus: true,
              onSubmitted: creating ? null : (_) => _submit()),
          if (creating) ...[
            const SizedBox(height: 12),
            SecureField(
                controller: _repeat,
                label: 'Repeat PIN',
                secret: true,
                onSubmitted: (_) => _submit()),
          ],
          const SizedBox(height: 16),
          FilledButton(onPressed: _submit, child: const Text('Submit')),
        ],
      ],
    );
  }
}
