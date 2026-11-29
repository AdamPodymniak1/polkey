import 'package:material_ui/material_ui.dart';

ThemeData polkeyTheme() => ThemeData(
      colorScheme: ColorScheme.fromSeed(seedColor: Colors.cyan, brightness: Brightness.dark),
      inputDecorationTheme: const InputDecorationTheme(border: OutlineInputBorder()),
    );

void showNotice(BuildContext context, String text) {
  final messenger = ScaffoldMessenger.maybeOf(context);
  messenger
    ?..hideCurrentSnackBar()
    ..showSnackBar(SnackBar(content: Text(text)));
}

Future<bool> confirmAction(BuildContext context, String title, String text,
    {String action = 'Continue'}) async {
  final result = await showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(title),
      content: Text(text),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
        FilledButton(onPressed: () => Navigator.pop(context, true), child: Text(action)),
      ],
    ),
  );
  return result ?? false;
}

class FormEntry {
  const FormEntry(this.label, {this.secret = false, this.initial = ''});
  final String label;
  final bool secret;
  final String initial;
}

Future<List<String>?> askFields(BuildContext context, String title, List<FormEntry> entries,
    {String action = 'OK', String? hint}) {
  return showDialog<List<String>>(
    context: context,
    builder: (context) => _FieldsDialog(title, entries, action, hint),
  );
}

class _FieldsDialog extends StatefulWidget {
  const _FieldsDialog(this.title, this.entries, this.action, this.hint);
  final String title;
  final List<FormEntry> entries;
  final String action;
  final String? hint;

  @override
  State<_FieldsDialog> createState() => _FieldsDialogState();
}

class _FieldsDialogState extends State<_FieldsDialog> {
  late final List<TextEditingController> _controllers = [
    for (final entry in widget.entries) TextEditingController(text: entry.initial),
  ];

  @override
  void dispose() {
    for (final controller in _controllers) {
      controller.dispose();
    }
    super.dispose();
  }

  void _submit() => Navigator.pop(context, [for (final c in _controllers) c.text]);

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(widget.title),
      scrollable: true,
      content: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (widget.hint != null)
            Padding(padding: const EdgeInsets.only(bottom: 12), child: Text(widget.hint!)),
          for (var i = 0; i < widget.entries.length; i++)
            Padding(
              padding: const EdgeInsets.only(bottom: 12),
              child: SecureField(
                controller: _controllers[i],
                label: widget.entries[i].label,
                secret: widget.entries[i].secret,
                autofocus: i == 0,
              ),
            ),
        ],
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
        FilledButton(onPressed: _submit, child: Text(widget.action)),
      ],
    );
  }
}

class SecureField extends StatelessWidget {
  const SecureField({
    super.key,
    required this.controller,
    required this.label,
    this.secret = false,
    this.autofocus = false,
    this.onSubmitted,
  });

  final TextEditingController controller;
  final String label;
  final bool secret;
  final bool autofocus;
  final ValueChanged<String>? onSubmitted;

  @override
  Widget build(BuildContext context) {
    return TextField(
      controller: controller,
      obscureText: secret,
      autofocus: autofocus,
      autocorrect: false,
      enableSuggestions: false,
      enableIMEPersonalizedLearning: false,
      keyboardType: secret ? TextInputType.visiblePassword : TextInputType.text,
      onSubmitted: onSubmitted,
      decoration: InputDecoration(labelText: label),
    );
  }
}

class SectionCard extends StatelessWidget {
  const SectionCard({super.key, required this.title, required this.children, this.trailing});
  final String title;
  final List<Widget> children;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    return Card(
      margin: const EdgeInsets.fromLTRB(12, 6, 12, 6),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(child: Text(title, style: Theme.of(context).textTheme.titleMedium)),
                ?trailing,
              ],
            ),
            const SizedBox(height: 8),
            ...children,
          ],
        ),
      ),
    );
  }
}

class LetterAvatar extends StatelessWidget {
  const LetterAvatar(this.name, {super.key});
  final String name;

  @override
  Widget build(BuildContext context) {
    final clean = name.trim().replaceFirst(RegExp(r'^www\.', caseSensitive: false), '');
    var hue = 0;
    for (final unit in clean.toLowerCase().codeUnits) {
      hue = (hue * 31 + unit) % 360;
    }
    return CircleAvatar(
      radius: 16,
      backgroundColor: HSLColor.fromAHSL(1, hue.toDouble(), 0.55, 0.35).toColor(),
      foregroundColor: Colors.white,
      child: Text(clean.isEmpty ? '?' : clean.characters.first.toUpperCase()),
    );
  }
}
