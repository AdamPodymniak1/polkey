import 'dart:async';

import 'package:flutter/widgets.dart';

import '../platform/system_bridge.dart';
import 'device_session.dart';

class LifecycleLock extends StatefulWidget {
  const LifecycleLock({
    super.key,
    required this.session,
    required this.child,
    this.dialogGrace = const Duration(minutes: 2),
  });
  final DeviceSession session;
  final Widget child;
  final Duration dialogGrace;

  @override
  State<LifecycleLock> createState() => _LifecycleLockState();
}

class _LifecycleLockState extends State<LifecycleLock> with WidgetsBindingObserver {
  Timer? _grace;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    _grace?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      _grace?.cancel();
    } else if (state == AppLifecycleState.paused || state == AppLifecycleState.detached) {
      _grace?.cancel();
      if (SystemBridge.dialogOpen && state == AppLifecycleState.paused) {
        _grace = Timer(widget.dialogGrace, widget.session.detach);
      } else {
        widget.session.detach();
      }
    }
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
