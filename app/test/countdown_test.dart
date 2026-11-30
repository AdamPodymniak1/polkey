import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:polkey/ui/theme.dart';
import 'package:polkey/ui/totp_tab.dart';

void main() {
  test('the fraction runs from full to empty within one step', () {
    DateTime at(int microseconds) => DateTime.fromMicrosecondsSinceEpoch(microseconds, isUtc: true);
    expect(totpFraction(at(60000000)), 1);
    expect(totpFraction(at(75000000)), 0.5);
    expect(totpFraction(at(89999000)), closeTo(0.0000333, 0.000001));
    expect(totpFraction(at(90000000)), 1);
  });

  testWidgets('the bar moves on every frame and turns red near the end', (tester) async {
    var now = DateTime.fromMicrosecondsSinceEpoch(60000000, isUtc: true);
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: CountdownBar(clock: () => now))));
    LinearProgressIndicator bar() =>
        tester.widget<LinearProgressIndicator>(find.byType(LinearProgressIndicator));
    final seen = <double>[];
    for (var frame = 0; frame < 30; frame++) {
      now = now.add(const Duration(microseconds: 16667));
      await tester.pump(const Duration(microseconds: 16667));
      seen.add(bar().value!);
    }
    expect(seen.toSet().length, 30);
    for (var i = 1; i < seen.length; i++) {
      expect(seen[i], lessThan(seen[i - 1]));
    }
    expect(bar().color, isNull);
    now = DateTime.fromMicrosecondsSinceEpoch(86000000, isUtc: true);
    await tester.pump(const Duration(milliseconds: 16));
    expect(bar().color, PolkeyColors.accent);
    await tester.pumpWidget(const SizedBox());
  });
}
