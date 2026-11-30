import 'dart:convert';
import 'dart:typed_data';

const int _maxDepth = 16;

Uint8List joinBytes(Iterable<List<int>> parts) {
  final builder = BytesBuilder(copy: false);
  for (final part in parts) {
    builder.add(part);
  }
  return builder.toBytes();
}

Uint8List _head(int major, int value) {
  if (value < 24) return Uint8List.fromList([(major << 5) | value]);
  final size = value < 0x100 ? 1 : value < 0x10000 ? 2 : value < 0x100000000 ? 4 : 0;
  if (size == 0) throw const FormatException('CBOR value is too large');
  final out = Uint8List(size + 1);
  out[0] = (major << 5) | (size == 1 ? 24 : size == 2 ? 25 : 26);
  for (var i = 0; i < size; i++) {
    out[size - i] = (value >> (8 * i)) & 0xff;
  }
  return out;
}

int _canonical(Uint8List a, Uint8List b) {
  if ((a[0] >> 5) != (b[0] >> 5)) return (a[0] >> 5) - (b[0] >> 5);
  if (a.length != b.length) return a.length - b.length;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return a[i] - b[i];
  }
  return 0;
}

Uint8List cborEncode(Object? value, [int depth = 0]) {
  if (depth > _maxDepth) throw const FormatException('CBOR value is nested too deeply');
  if (value == null) return Uint8List.fromList([0xf6]);
  if (value is bool) return Uint8List.fromList([value ? 0xf5 : 0xf4]);
  if (value is int) return value >= 0 ? _head(0, value) : _head(1, -1 - value);
  if (value is String) {
    final bytes = utf8.encode(value);
    return joinBytes([_head(3, bytes.length), bytes]);
  }
  if (value is Uint8List) return joinBytes([_head(2, value.length), value]);
  if (value is List) {
    return joinBytes([_head(4, value.length), ...value.map((item) => cborEncode(item, depth + 1))]);
  }
  if (value is Map) {
    final pairs = [
      for (final entry in value.entries)
        (cborEncode(entry.key, depth + 1), cborEncode(entry.value, depth + 1))
    ]..sort((a, b) => _canonical(a.$1, b.$1));
    return joinBytes([
      _head(5, pairs.length),
      for (final pair in pairs) ...[pair.$1, pair.$2]
    ]);
  }
  throw FormatException('CBOR cannot encode ${value.runtimeType}');
}

class _Reader {
  _Reader(this.data);
  final Uint8List data;
  int offset = 0;

  Uint8List take(int length) {
    if (length < 0 || length > data.length - offset) {
      throw const FormatException('CBOR data is truncated');
    }
    final part = Uint8List.fromList(Uint8List.sublistView(data, offset, offset + length));
    offset += length;
    return part;
  }

  Object? read(int depth) {
    if (depth > _maxDepth) throw const FormatException('CBOR value is nested too deeply');
    final first = take(1)[0];
    final major = first >> 5;
    final info = first & 0x1f;
    if (major == 7) {
      if (info == 20) return false;
      if (info == 21) return true;
      if (info == 22) return null;
      throw const FormatException('Unsupported CBOR simple value');
    }
    var value = info;
    if (info >= 24) {
      if (info > 26) throw const FormatException('Unsupported CBOR length');
      value = take(1 << (info - 24)).fold(0, (sum, byte) => sum * 256 + byte);
    }
    switch (major) {
      case 0:
        return value;
      case 1:
        return -1 - value;
      case 2:
        return take(value);
      case 3:
        return utf8.decode(take(value));
      case 4:
        if (value > data.length - offset) throw const FormatException('CBOR data is truncated');
        return [for (var i = 0; i < value; i++) read(depth + 1)];
      case 5:
        if (value > data.length - offset) throw const FormatException('CBOR data is truncated');
        final map = <Object, Object?>{};
        for (var i = 0; i < value; i++) {
          final key = read(depth + 1);
          if (key is! int && key is! String) throw const FormatException('Unsupported CBOR map key');
          if (map.containsKey(key)) throw const FormatException('Duplicate CBOR map key');
          map[key!] = read(depth + 1);
        }
        return map;
      default:
        throw const FormatException('Unsupported CBOR type');
    }
  }
}

(Object?, int) cborDecodeFirst(Uint8List data) {
  final reader = _Reader(data);
  final value = reader.read(0);
  return (value, reader.offset);
}

Object? cborDecode(Uint8List data) {
  final (value, length) = cborDecodeFirst(data);
  if (length != data.length) throw const FormatException('Unexpected data after CBOR value');
  return value;
}
