import 'dart:convert';

import 'package:material_ui/material_ui.dart';

import '../session/device_session.dart';
import 'common.dart';

class ConsoleScreen extends StatefulWidget {
  const ConsoleScreen({super.key, required this.session});
  final DeviceSession session;

  @override
  State<ConsoleScreen> createState() => _ConsoleScreenState();
}

class _ConsoleScreenState extends State<ConsoleScreen> {
  final TextEditingController _input = TextEditingController();

  @override
  void dispose() {
    _input.dispose();
    super.dispose();
  }

  void _send() {
    try {
      final command = jsonDecode(_input.text.trim());
      if (command is! Map<String, dynamic>) throw const FormatException();
      widget.session.send(command);
      _input.clear();
    } on FormatException {
      showNotice(context, 'Enter a JSON object, for example {"cmd":"help"}.');
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Terminal')),
      body: SafeArea(
        child: Column(
          children: [
            Expanded(
              child: ListenableBuilder(
                listenable: widget.session,
                builder: (context, _) {
                  final log = widget.session.log;
                  return ListView.builder(
                    reverse: true,
                    padding: const EdgeInsets.all(8),
                    itemCount: log.length,
                    itemBuilder: (context, index) => SelectableText(
                      log[log.length - 1 - index],
                      style: const TextStyle(
                          fontSize: 11, height: 1.6, color: PolkeyColors.soft),
                    ),
                  );
                },
              ),
            ),
            Padding(
              padding: const EdgeInsets.all(8),
              child: Row(children: [
                Expanded(
                  child: SecureField(
                    controller: _input,
                    label: 'Command (JSON)',
                    onSubmitted: (_) => _send(),
                  ),
                ),
                IconButton(onPressed: _send, icon: const Icon(Icons.send), tooltip: 'Send'),
              ]),
            ),
          ],
        ),
      ),
    );
  }
}
