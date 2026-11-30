import 'dart:async';

import 'package:flutter/scheduler.dart';
import 'package:material_ui/material_ui.dart';

import '../platform/system_bridge.dart';
import '../session/device_session.dart';
import 'common.dart';

class TotpTab extends StatefulWidget {
  const TotpTab({super.key, required this.session});
  final DeviceSession session;

  @override
  State<TotpTab> createState() => _TotpTabState();
}

class _TotpTabState extends State<TotpTab> {
  Timer? _timer;
  int _step = DateTime.now().millisecondsSinceEpoch ~/ 30000;

  @override
  void initState() {
    super.initState();
    widget.session.refreshTotp();
    _timer = Timer.periodic(const Duration(milliseconds: 250), (_) {
      if (!mounted) return;
      final step = DateTime.now().millisecondsSinceEpoch ~/ 30000;
      if (step != _step) {
        _step = step;
        widget.session.refreshTotp();
      }
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _add() async {
    final values = await askFields(context, 'New authenticator', const [
      FormEntry('Account name'),
      FormEntry('Base32 secret', secret: true),
    ], action: 'Save');
    if (values == null || !mounted) return;
    if (values[0].trim().isEmpty || values[1].trim().isEmpty) {
      showNotice(context, 'Name and secret are required.');
      return;
    }
    await widget.session.saveTotp(values[0].trim(), values[1]);
  }

  @override
  Widget build(BuildContext context) {
    final codes = widget.session.totpCodes.entries.toList();
    return Scaffold(
      floatingActionButton: FloatingActionButton(
          onPressed: _add, tooltip: 'Add authenticator', child: const Icon(Icons.add)),
      body: RefreshIndicator(
        onRefresh: widget.session.refreshTotp,
        child: ListView(
          padding: const EdgeInsets.only(bottom: 88),
          children: [
            const CountdownBar(),
            if (codes.isEmpty)
              const Padding(
                  padding: EdgeInsets.all(24), child: Text('No authenticators found.')),
            for (final entry in codes)
              ListTile(
                leading: LetterAvatar(entry.key),
                title: Text(entry.key),
                subtitle: Text(
                  entry.value.length == 6
                      ? '${entry.value.substring(0, 3)} ${entry.value.substring(3)}'
                      : entry.value,
                  style: const TextStyle(
                      fontSize: 26,
                      fontWeight: FontWeight.w700,
                      letterSpacing: 2,
                      color: PolkeyColors.text),
                ),
                onTap: () async {
                  await SystemBridge.copySecret(entry.value);
                  if (context.mounted) showNotice(context, 'Code copied.');
                },
                trailing: IconButton(
                  icon: const Icon(Icons.delete_outline),
                  tooltip: 'Delete',
                  onPressed: () async {
                    if (await confirmAction(context, 'Delete',
                        "Permanently delete '${entry.key}'?", action: 'Delete', danger: true)) {
                      await widget.session.deleteTotp(entry.key);
                    }
                  },
                ),
              ),
          ],
        ),
      ),
    );
  }
}

double totpFraction(DateTime now) => (30000000 - now.microsecondsSinceEpoch % 30000000) / 30000000;

class CountdownBar extends StatefulWidget {
  const CountdownBar({super.key, this.clock = DateTime.now});
  final DateTime Function() clock;

  @override
  State<CountdownBar> createState() => _CountdownBarState();
}

class _CountdownBarState extends State<CountdownBar> with SingleTickerProviderStateMixin {
  late final Ticker _ticker;
  late final ValueNotifier<double> _fraction = ValueNotifier(totpFraction(widget.clock()));

  @override
  void initState() {
    super.initState();
    _ticker = createTicker((_) => _fraction.value = totpFraction(widget.clock()))..start();
  }

  @override
  void dispose() {
    _ticker.dispose();
    _fraction.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return RepaintBoundary(
      child: ValueListenableBuilder<double>(
        valueListenable: _fraction,
        builder: (context, fraction, _) => LinearProgressIndicator(
          value: fraction,
          color: fraction <= 5 / 30 ? PolkeyColors.accent : null,
        ),
      ),
    );
  }
}
