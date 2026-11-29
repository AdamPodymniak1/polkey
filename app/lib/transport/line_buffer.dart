import 'dart:convert';
import 'dart:typed_data';

class LineBuffer {
  LineBuffer({this.maxLength = 1 << 20});

  final int maxLength;
  BytesBuilder _pending = BytesBuilder(copy: true);
  bool _overflow = false;

  List<String> add(List<int> data) {
    final lines = <String>[];
    var start = 0;
    for (var i = 0; i < data.length; i++) {
      if (data[i] != 0x0a) continue;
      _append(data, start, i);
      if (!_overflow) {
        final line = utf8.decode(_pending.takeBytes(), allowMalformed: true).trim();
        if (line.isNotEmpty) lines.add(line);
      }
      _overflow = false;
      _pending = BytesBuilder(copy: true);
      start = i + 1;
    }
    _append(data, start, data.length);
    return lines;
  }

  void _append(List<int> data, int start, int end) {
    if (_overflow || end <= start) return;
    if (_pending.length + (end - start) > maxLength) {
      _overflow = true;
      _pending = BytesBuilder(copy: true);
      return;
    }
    _pending.add(data.sublist(start, end));
  }
}
