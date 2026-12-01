class PublicSuffixList {
  PublicSuffixList.parse(String text) {
    for (final raw in text.split('\n')) {
      var line = raw.trim();
      if (line.isEmpty || line.startsWith('//')) continue;
      var target = _rules;
      if (line.startsWith('!')) {
        target = _exceptions;
        line = line.substring(1);
      } else if (line.startsWith('*.')) {
        target = _wildcards;
        line = line.substring(2);
      }
      target.add(line);
    }
    if (_rules.length < 1000) throw const FormatException('The public suffix list is incomplete');
  }

  final Set<String> _rules = {};
  final Set<String> _wildcards = {};
  final Set<String> _exceptions = {};

  String publicSuffix(String domain) {
    final labels = domain.split('.');
    for (var start = 0; start < labels.length; start++) {
      final candidate = labels.sublist(start).join('.');
      final parent = labels.sublist(start + 1).join('.');
      if (_exceptions.contains(candidate)) return parent;
      if (_rules.contains(candidate)) return candidate;
      if (parent.isNotEmpty && _wildcards.contains(parent)) return candidate;
    }
    return labels.last;
  }
}

final RegExp _address = RegExp(r'^\d+(\.\d+){3}$');
final RegExp _domain = RegExp(r'^[a-z0-9_-]+(\.[a-z0-9_-]+)*$');

bool _isAddress(String host) => host.contains(':') || _address.hasMatch(host);

String? originHost(String origin) {
  final url = Uri.tryParse(origin);
  if (url == null || (url.scheme != 'https' && url.scheme != 'http')) return null;
  final host = url.host;
  if (host.isEmpty || _isAddress(host) || !_domain.hasMatch(host) || url.origin != origin) return null;
  if (url.scheme == 'https') return host;
  return host == 'localhost' || host.endsWith('.localhost') ? host : null;
}

String? resolveAppRpId(String? requested, Set<String> verified, PublicSuffixList list) {
  if (requested == null || !_domain.hasMatch(requested) || _isAddress(requested)) return null;
  if (!verified.contains(requested)) return null;
  final suffix = list.publicSuffix(requested);
  return requested != suffix && requested.endsWith('.$suffix') ? requested : null;
}

String? resolveRpId(String? requested, String origin, PublicSuffixList list) {
  final host = originHost(origin);
  if (host == null) return null;
  if (requested == null) return host;
  if (!_domain.hasMatch(requested) || _isAddress(requested)) return null;
  if (requested == host) return requested;
  if (!host.endsWith('.$requested')) return null;
  final suffix = list.publicSuffix(host);
  if (requested == suffix || !requested.endsWith('.$suffix')) return null;
  return list.publicSuffix(requested) == suffix ? requested : null;
}
