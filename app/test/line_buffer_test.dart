import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:polkey/transport/line_buffer.dart';

void main() {
  test('lines are assembled across arbitrary fragments', () {
    final data = utf8.encode('pierwsza linia\r\nzażółć gęślą\n\n{"a":1}\n');
    for (var size = 1; size <= data.length; size++) {
      final buffer = LineBuffer();
      final lines = <String>[];
      for (var offset = 0; offset < data.length; offset += size) {
        final end = offset + size < data.length ? offset + size : data.length;
        lines.addAll(buffer.add(data.sublist(offset, end)));
      }
      expect(lines, ['pierwsza linia', 'zażółć gęślą', '{"a":1}'], reason: 'size $size');
    }
  });

  test('an oversized line is dropped without affecting the next one', () {
    final buffer = LineBuffer(maxLength: 8);
    expect(buffer.add(utf8.encode('123456')), isEmpty);
    expect(buffer.add(utf8.encode('789012345')), isEmpty);
    expect(buffer.add(utf8.encode('x\nok\n')), ['ok']);
  });
}
