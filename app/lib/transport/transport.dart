abstract class LineTransport {
  bool get isBluetooth;
  String get label;
  Stream<String> get lines;
  Future<void> write(String line);
  Future<void> close();
}

class TransportException implements Exception {
  const TransportException(this.message);
  final String message;
  @override
  String toString() => message;
}
