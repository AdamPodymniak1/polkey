import 'dart:async';
import 'dart:math';

import 'package:material_ui/material_ui.dart';

import 'theme.dart';

const String _ramp = ' .:-=+*#%@';
const double _cellWidth = 8;
const double _cellHeight = 11;
const Duration _frame = Duration(milliseconds: 70);
const int _revealFrames = 13;
const int _levels = 8;

class AsciiField extends StatefulWidget {
  const AsciiField({super.key, this.busy = false});
  final bool busy;

  @override
  State<AsciiField> createState() => _AsciiFieldState();
}

class _AsciiFieldState extends State<AsciiField> {
  final ValueNotifier<int> _tick = ValueNotifier(0);
  Timer? _timer;
  late final AppLifecycleListener _lifecycle;
  double _time = 2.4;
  int _age = 0;
  bool _hidden = false;

  bool get _still => MediaQuery.maybeDisableAnimationsOf(context) ?? false;

  @override
  void initState() {
    super.initState();
    _lifecycle = AppLifecycleListener(
      onHide: () {
        _hidden = true;
        _wake();
      },
      onShow: () {
        _hidden = false;
        _wake();
      },
    );
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _wake();
  }

  @override
  void didUpdateWidget(AsciiField oldWidget) {
    super.didUpdateWidget(oldWidget);
    _wake();
  }

  @override
  void dispose() {
    _lifecycle.dispose();
    _timer?.cancel();
    _tick.dispose();
    super.dispose();
  }

  void _wake() {
    final still = _still;
    if (still) _age = _revealFrames;
    if (still || _hidden || !TickerMode.valuesOf(context).enabled) {
      _timer?.cancel();
      _timer = null;
      return;
    }
    _timer ??= Timer.periodic(_frame, (_) => _advance());
  }

  void _advance() {
    if (!mounted) return;
    _age++;
    _time += widget.busy ? 0.11 : 0.05;
    _tick.value++;
  }

  @override
  Widget build(BuildContext context) {
    return RepaintBoundary(
      child: CustomPaint(painter: _AsciiPainter(this, _tick), child: const SizedBox.expand()),
    );
  }
}

class _AsciiPainter extends CustomPainter {
  _AsciiPainter(this.state, Listenable repaint) : super(repaint: repaint);
  final _AsciiFieldState state;

  static final Map<int, TextPainter> _glyphs = {};

  static TextPainter _glyph(int index, int level) {
    return _glyphs.putIfAbsent(index * (_levels + 1) + level, () {
      final color = level == _levels
          ? PolkeyColors.accent
          : const Color(0xFFAAAEBB).withValues(alpha: 0.12 + 0.6 * level / _levels);
      return TextPainter(
        text: TextSpan(
            text: _ramp[index],
            style: TextStyle(fontFamily: polkeyFont, fontSize: 10, color: color, height: 1)),
        textDirection: TextDirection.ltr,
      )..layout();
    });
  }

  static double _clamp(double value) => value.clamp(0, 1).toDouble();

  @override
  void paint(Canvas canvas, Size size) {
    if (size.isEmpty) return;
    final time = state._time;
    final reveal = _clamp(state._age / _revealFrames);
    final hot = state.widget.busy ? 0.38 : 0.6;
    final columns = (size.width / _cellWidth).ceil();
    final rows = (size.height / _cellHeight).ceil();
    final offsetX = (size.width - columns * _cellWidth) / 2;
    final offsetY = (size.height - rows * _cellHeight) / 2;
    final reach = min(size.width / 2, size.height * 3.6);
    canvas.clipRect(Offset.zero & size);
    for (var row = 0; row < rows; row++) {
      final top = offsetY + (row + 0.5) * _cellHeight - size.height / 2;
      final y = top / (size.height / 2);
      for (var column = 0; column < columns; column++) {
        final left = offsetX + (column + 0.5) * _cellWidth - size.width / 2;
        final x = left / reach;
        final radius = sqrt(x * x + y * y * 0.3025);
        if (radius > reveal * 1.2) continue;
        final angle = atan2(top * 3, left);
        final rays = 0.5 + 0.5 * sin(angle * 17 + sin(radius * 6 - time) * 1.3 + time * 0.6);
        final rings = 0.5 + 0.5 * sin(radius * 13 - time * 3.1);
        final fade = _clamp((radius - 0.3) * 3.2) * _clamp((1.08 - radius) * 2.2);
        final value = pow(rays * 0.7 + rings * 0.3, 2.4) * fade;
        final index = min(_ramp.length - 1, (value * _ramp.length).floor());
        if (index == 0) continue;
        final level = value > hot ? _levels : min(_levels - 1, (value * _levels).floor());
        _glyph(index, level).paint(canvas,
            Offset(offsetX + column * _cellWidth, offsetY + row * _cellHeight));
      }
    }
  }

  @override
  bool shouldRepaint(_AsciiPainter oldDelegate) => true;
}

class Masthead extends StatelessWidget {
  const Masthead({super.key, this.busy = false, this.kicker = 'hardware vault', this.height = 112});
  final bool busy;
  final String kicker;
  final double height;

  @override
  Widget build(BuildContext context) {
    return Container(
      height: height,
      decoration: const BoxDecoration(
        gradient: LinearGradient(
            begin: Alignment.topCenter,
            end: Alignment.bottomCenter,
            colors: [Color(0xFF121A35), PolkeyColors.background]),
        border: Border(bottom: BorderSide(color: PolkeyColors.line)),
      ),
      child: Stack(
        fit: StackFit.expand,
        children: [
          ExcludeSemantics(child: AsciiField(busy: busy)),
          Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Container(
                color: PolkeyColors.background,
                padding: const EdgeInsets.symmetric(horizontal: 10),
                child: const Text.rich(
                  TextSpan(text: 'polkey', children: [
                    TextSpan(text: '_', style: TextStyle(color: PolkeyColors.accent)),
                  ]),
                  textScaler: TextScaler.noScaling,
                  style: TextStyle(
                      fontFamily: polkeyFont,
                      fontSize: 24,
                      fontWeight: FontWeight.w700,
                      letterSpacing: 8,
                      height: 1.2,
                      color: PolkeyColors.text),
                ),
              ),
              const SizedBox(height: 4),
              Container(
                color: PolkeyColors.background,
                padding: const EdgeInsets.symmetric(horizontal: 8),
                child: Text(kicker.toUpperCase(),
                    textScaler: TextScaler.noScaling,
                    style: const TextStyle(
                        fontFamily: polkeyFont,
                        fontSize: 10,
                        letterSpacing: 2.4,
                        color: PolkeyColors.mute)),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
