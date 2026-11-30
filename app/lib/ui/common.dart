import 'package:material_ui/material_ui.dart';

import 'theme.dart';

export 'theme.dart';

void showNotice(BuildContext context, String text) {
  final messenger = ScaffoldMessenger.maybeOf(context);
  messenger
    ?..hideCurrentSnackBar()
    ..showSnackBar(SnackBar(content: Text(text)));
}

Future<bool> confirmAction(BuildContext context, String title, String text,
    {String action = 'Continue', bool danger = false}) async {
  final result = await showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(title),
      content: Text(text),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
        if (danger)
          OutlinedButton(
              style: dangerButtonStyle(),
              onPressed: () => Navigator.pop(context, true),
              child: Text(action))
        else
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
      child: Stack(
        children: [
          const Positioned(
              left: 0,
              top: 0,
              width: 28,
              height: 3,
              child: ColoredBox(color: PolkeyColors.accent)),
          Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                ConstrainedBox(
                  constraints: const BoxConstraints(minHeight: 32),
                  child: Row(
                    children: [
                      const ExcludeSemantics(
                          child: Text('/ ',
                              style: TextStyle(
                                  color: PolkeyColors.accent, fontWeight: FontWeight.w700))),
                      Expanded(
                          child: Text(title,
                              style: const TextStyle(
                                  fontSize: 13,
                                  fontWeight: FontWeight.w700,
                                  letterSpacing: 0.8,
                                  color: PolkeyColors.soft))),
                      ?trailing,
                    ],
                  ),
                ),
                const SizedBox(height: 8),
                ...children,
              ],
            ),
          ),
        ],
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
    return Container(
      width: 34,
      height: 34,
      alignment: Alignment.center,
      decoration: BoxDecoration(
        color: HSLColor.fromAHSL(1, hue.toDouble(), 0.35, 0.17).toColor(),
        border: Border(
            bottom: BorderSide(
                width: 2, color: HSLColor.fromAHSL(1, hue.toDouble(), 0.8, 0.62).toColor())),
      ),
      child: Text(clean.isEmpty ? '?' : clean.characters.first.toUpperCase(),
          textScaler: TextScaler.noScaling,
          style: const TextStyle(fontWeight: FontWeight.w700, color: PolkeyColors.text)),
    );
  }
}

class Reveal extends StatelessWidget {
  const Reveal({super.key, required this.child});
  final Widget child;

  @override
  Widget build(BuildContext context) {
    if (MediaQuery.maybeDisableAnimationsOf(context) ?? false) return child;
    return TweenAnimationBuilder<double>(
      tween: Tween(begin: 0, end: 1),
      duration: const Duration(milliseconds: 220),
      curve: Curves.easeOutCubic,
      child: child,
      builder: (context, value, child) => Opacity(
        opacity: value,
        child: Transform.translate(offset: Offset(0, 8 * (1 - value)), child: child),
      ),
    );
  }
}

class AlertStrip extends StatelessWidget {
  const AlertStrip(this.text,
      {super.key, this.icon = Icons.fingerprint, this.color = PolkeyColors.accent});
  final String text;
  final IconData icon;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Reveal(
      child: Container(
        width: double.infinity,
        margin: const EdgeInsets.fromLTRB(12, 8, 12, 4),
        padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(
          color: Color.alphaBlend(color.withValues(alpha: 0.1), PolkeyColors.surface),
          border: Border.all(color: color),
        ),
        child: Row(
          children: [
            Icon(icon, color: color),
            const SizedBox(width: 12),
            Expanded(child: Text(text, style: const TextStyle(fontWeight: FontWeight.w700))),
          ],
        ),
      ),
    );
  }
}

class PairingCode extends StatelessWidget {
  const PairingCode(this.code, {super.key});
  final String code;

  @override
  Widget build(BuildContext context) {
    return FittedBox(
      fit: BoxFit.scaleDown,
      child: Text(code,
          style: const TextStyle(
              fontSize: 34,
              fontWeight: FontWeight.w700,
              letterSpacing: 4,
              color: PolkeyColors.accent)),
    );
  }
}
