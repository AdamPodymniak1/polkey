import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import '../protocol/tunnel.dart';
import 'cbor.dart';
import 'ctap.dart';
import 'rp.dart';

const Map<String, int> _protectionPolicies = {
  'userVerificationOptional': 1,
  'userVerificationOptionalWithCredentialIDList': 2,
  'userVerificationRequired': 3,
};
const Set<int> _alwaysResident = {-257, -48, -49, -50};
const Map<int, int> _mlDsaOids = {-48: 0x11, -49: 0x12, -50: 0x13};

class PasskeyException implements Exception {
  const PasskeyException(this.name, this.message);
  final String name;
  final String message;
  @override
  String toString() => message;
}

class PasskeyAccount {
  const PasskeyAccount(this.name, this.displayName);
  final String name;
  final String displayName;
}

abstract class PasskeyUi {
  void notice(String text);
  Future<String?> askPin(int retries);
  Future<int?> chooseAccount(List<PasskeyAccount> accounts);
}

String toBase64Url(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

Uint8List fromBase64Url(Object? text, String name) {
  if (text is! String || !RegExp(r'^[A-Za-z0-9_-]*={0,2}$').hasMatch(text)) {
    throw PasskeyException('TypeError', 'Invalid $name');
  }
  try {
    return base64Url.decode(base64Url.normalize(text));
  } on FormatException {
    throw PasskeyException('TypeError', 'Invalid $name');
  }
}

Map<String, dynamic> _object(Object? value) => value is Map<String, dynamic> ? value : const {};

List<Uint8List> _descriptors(Object? list, String name) {
  if (list == null) return const [];
  if (list is! List) throw PasskeyException('TypeError', 'Invalid $name');
  return [
    for (final entry in list)
      if (entry is Map && entry['type'] == 'public-key') fromBase64Url(entry['id'], name)
  ];
}

int? _integer(Object? value) {
  if (value is int) return value;
  if (value is double) {
    return value.isFinite && value == value.truncateToDouble() ? value.toInt() : null;
  }
  return value is String ? int.tryParse(value) : null;
}

class CreationRequest {
  CreationRequest(Map<String, dynamic> options) {
    challenge = fromBase64Url(options['challenge'], 'challenge');
    final user = _object(options['user']);
    userId = fromBase64Url(user['id'], 'user id');
    if (userId.isEmpty || userId.length > 64) {
      throw const PasskeyException('TypeError', 'The user id must be 1 to 64 bytes long');
    }
    final name = user['name'];
    if (name is! String) throw const PasskeyException('TypeError', 'Missing user name');
    userName = name;
    displayName = user['displayName'] is String ? user['displayName'] as String : name;
    final rp = _object(options['rp']);
    requestedRpId = rp['id'] is String ? rp['id'] as String : null;
    rpName = rp['name'] is String ? rp['name'] as String : '';
    final selection = _object(options['authenticatorSelection']);
    attachment = selection['authenticatorAttachment'] as Object?;
    residentKey = selection['residentKey'] is String
        ? selection['residentKey'] as String
        : selection['requireResidentKey'] == true ? 'required' : 'discouraged';
    userVerification = selection['userVerification'] is String
        ? selection['userVerification'] as String
        : 'preferred';
    final listed = options['pubKeyCredParams'];
    algorithms = [
      if (listed is List)
        for (final entry in listed)
          if (entry is Map && entry['type'] == 'public-key') ?_integer(entry['alg'])
    ];
    if (listed is! List || listed.isEmpty) algorithms = [-7, -257];
    exclude = _descriptors(options['excludeCredentials'], 'excluded credential');
    attestation = options['attestation'] is String ? options['attestation'] as String : 'none';
    extensions = _object(options['extensions']);
  }

  late final Uint8List challenge;
  late final Uint8List userId;
  late final String userName;
  late final String displayName;
  late final String? requestedRpId;
  late final String rpName;
  late final Object? attachment;
  late final String residentKey;
  late final String userVerification;
  late List<int> algorithms;
  late final List<Uint8List> exclude;
  late final String attestation;
  late final Map<String, dynamic> extensions;
}

class AssertionRequest {
  AssertionRequest(Map<String, dynamic> options) {
    challenge = fromBase64Url(options['challenge'], 'challenge');
    requestedRpId = options['rpId'] is String ? options['rpId'] as String : null;
    allow = _descriptors(options['allowCredentials'], 'allowed credential');
    userVerification = options['userVerification'] is String
        ? options['userVerification'] as String
        : 'preferred';
    extensions = _object(options['extensions']);
  }

  late final Uint8List challenge;
  late final String? requestedRpId;
  late final List<Uint8List> allow;
  late final String userVerification;
  late final Map<String, dynamic> extensions;
}

class PasskeyContext {
  const PasskeyContext(
      {required this.rpId,
      required this.origin,
      this.clientDataHash,
      this.packageName,
      this.appName});

  factory PasskeyContext.fromRequest(
      Map<String, dynamic> request, String? requestedRpId, PublicSuffixList list) {
    final origin = request['origin'] as String;
    final packageName = request['packageName'] as String?;
    if (packageName == null) {
      final rpId = resolveRpId(requestedRpId, origin, list);
      if (rpId == null) {
        throw const PasskeyException(
            'SecurityError', 'The site may not use this relying party identifier.');
      }
      return PasskeyContext(
          rpId: rpId, origin: origin, clientDataHash: request['clientDataHash'] as Uint8List?);
    }
    final appName = request['appName'] as String? ?? packageName;
    final domains = {for (final domain in request['domains'] as List? ?? const []) '$domain'};
    final rpId = resolveAppRpId(requestedRpId, domains, list);
    if (rpId == null) {
      throw PasskeyException(
          'SecurityError',
          requestedRpId == null
              ? '$appName did not name the domain of the passkey.'
              : 'Android has not verified that $appName belongs to $requestedRpId.');
    }
    return PasskeyContext(rpId: rpId, origin: origin, packageName: packageName, appName: appName);
  }

  final String rpId;
  final String origin;
  final Uint8List? clientDataHash;
  final String? packageName;
  final String? appName;
}

class AuthenticatorData {
  AuthenticatorData(Uint8List data) {
    if (data.length < 37) throw const FormatException('Authenticator data is too short');
    flags = data[32];
    var offset = 37;
    if (flags & 0x40 != 0) {
      if (data.length < 55) throw const FormatException('Authenticator data is truncated');
      final length = (data[53] << 8) | data[54];
      if (data.length < 55 + length) throw const FormatException('Authenticator data is truncated');
      credentialId = Uint8List.fromList(data.sublist(55, 55 + length));
      final (key, used) = cborDecodeFirst(Uint8List.sublistView(data, 55 + length));
      publicKey = key as Map<Object, Object?>;
      offset = 55 + length + used;
    }
    if (flags & 0x80 != 0) {
      extensions = cborDecode(Uint8List.sublistView(data, offset)) as Map<Object, Object?>;
    }
  }

  late final int flags;
  Uint8List? credentialId;
  Map<Object, Object?>? publicKey;
  Map<Object, Object?> extensions = const {};
}

Uint8List _der(int tag, List<List<int>> parts) {
  final body = joinBytes(parts);
  final length = body.length;
  final head = length < 0x80
      ? [tag, length]
      : length < 0x100 ? [tag, 0x81, length] : [tag, 0x82, length >> 8, length & 0xff];
  return joinBytes([head, body]);
}

Uint8List _derInteger(Uint8List bytes) {
  var start = 0;
  while (start < bytes.length - 1 && bytes[start] == 0) {
    start++;
  }
  final trimmed = bytes.sublist(start);
  return _der(0x02, [if (trimmed[0] & 0x80 != 0) [0], trimmed]);
}

Uint8List? subjectPublicKeyInfo(Map<Object, Object?> cose) {
  final algorithm = cose[3];
  Uint8List oid(List<int> bytes) => _der(0x06, [bytes]);
  Uint8List bits(List<int> bytes) => _der(0x03, [[0], bytes]);
  Uint8List part(int key) => cose[key] as Uint8List;
  if (algorithm == -7) {
    return _der(0x30, [
      _der(0x30, [
        oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
      ]),
      bits(joinBytes([[4], part(-2), part(-3)])),
    ]);
  }
  if (algorithm == -8) {
    return _der(0x30, [
      _der(0x30, [oid([0x2b, 0x65, 0x70])]),
      bits(part(-2)),
    ]);
  }
  if (algorithm == -257) {
    return _der(0x30, [
      _der(0x30, [oid([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]), _der(0x05, [])]),
      bits(_der(0x30, [_derInteger(part(-1)), _derInteger(part(-2))])),
    ]);
  }
  final arc = _mlDsaOids[algorithm];
  if (arc != null) {
    return _der(0x30, [
      _der(0x30, [oid([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, arc])]),
      bits(part(-1)),
    ]);
  }
  return null;
}

class _Authorisation {
  const _Authorisation({this.parameter, this.builtIn = false, this.fingerprint = false});
  final Uint8List? parameter;
  final bool builtIn;
  final bool fingerprint;
}

class PasskeyProvider {
  PasskeyProvider(this.client, this.ui, {this.pinOnly = false});

  final CtapClient client;
  final PasskeyUi ui;
  final bool pinOnly;

  static PasskeyException translate(Object error) {
    if (error is PasskeyException) return error;
    if (error is! CtapException) return PasskeyException('NotAllowedError', '$error');
    const messages = {
      0x19: ('InvalidStateError', 'This key is already registered for the account'),
      0x26: ('NotSupportedError', 'The key supports none of the requested algorithms'),
      0x27: ('NotAllowedError', 'Another operation on the key cancelled this one'),
      0x28: ('NotAllowedError', 'The key has no room for more passkeys'),
      0x2d: ('NotAllowedError', 'The operation was cancelled'),
      0x2e: ('NotAllowedError', 'The key holds no passkey for this site'),
      0x2f: ('NotAllowedError', 'The key was not touched in time'),
      0x30: ('NotAllowedError', 'The key refused the operation'),
      0x32: ('NotAllowedError', 'The PIN is blocked'),
      0x34: ('NotAllowedError', 'Too many wrong PINs; reconnect the power of the key'),
      0x37: ('NotAllowedError', 'Change the PIN of the key first'),
      0x3a: ('NotAllowedError', 'The key was not touched in time'),
      0x3c: ('NotAllowedError', 'Fingerprint verification is blocked; use the PIN'),
    };
    final known = messages[error.code];
    return known == null
        ? PasskeyException('NotAllowedError', '$error')
        : PasskeyException(known.$1, known.$2);
  }

  Uint8List _clientData(String type, Uint8List challenge, PasskeyContext context) =>
      Uint8List.fromList(utf8.encode(jsonEncode({
        'type': type,
        'challenge': toBase64Url(challenge),
        'origin': context.origin,
        'crossOrigin': false,
        if (context.packageName != null) 'androidPackageName': context.packageName,
      })));

  Future<_Authorisation> _pin(int permissions, String rpId, Uint8List hash) async {
    while (true) {
      final retries = await client.pinRetries();
      if (retries == 0) throw const PasskeyException('NotAllowedError', 'The PIN is blocked');
      final pin = await ui.askPin(retries);
      if (pin == null) throw const PasskeyException('NotAllowedError', 'The PIN was not entered');
      try {
        final token = await client.pinToken(pin, permissions, rpId);
        return _Authorisation(parameter: CtapClient.authenticate(token, hash));
      } on CtapException catch (error) {
        if (error.code != 0x31) rethrow;
        ui.notice('Wrong PIN');
      }
    }
  }

  Future<_Authorisation> _authorise(AuthenticatorInfo info, bool needed, int permissions,
      String rpId, Uint8List hash, bool required, bool usePin) async {
    if (!needed) return const _Authorisation();
    if (info.forcePinChange) {
      throw const PasskeyException('NotAllowedError', 'Change the PIN of the key first');
    }
    if (info.builtInVerification && !usePin && !pinOnly) {
      if (!info.scopedTokens) return const _Authorisation(builtIn: true, fingerprint: true);
      ui.notice('Touch the fingerprint sensor of the key');
      final token = await client.verificationToken(permissions, rpId);
      return _Authorisation(parameter: CtapClient.authenticate(token, hash), fingerprint: true);
    }
    if (info.clientPin) return _pin(permissions, rpId, hash);
    if (required) {
      throw const PasskeyException(
          'NotAllowedError', 'Set a PIN or enrol a fingerprint on the key first');
    }
    return const _Authorisation();
  }

  Future<T> _verified<T>(
      AuthenticatorInfo info,
      bool needed,
      int permissions,
      String rpId,
      Uint8List hash,
      bool required,
      Future<T> Function(_Authorisation authorisation) run) async {
    var tried = false;
    try {
      final authorisation =
          await _authorise(info, needed, permissions, rpId, hash, required, false);
      tried = authorisation.fingerprint;
      return await run(authorisation);
    } on CtapException catch (error) {
      final attempted = tried || (info.builtInVerification && needed && !pinOnly);
      if (!attempted || !info.clientPin || !const [0x2b, 0x3c, 0x3f].contains(error.code)) {
        rethrow;
      }
      ui.notice('Fingerprint verification is not available, enter the PIN');
      return run(await _authorise(info, needed, permissions, rpId, hash, required, true));
    }
  }

  void _apply(Map<int, Object?> parameters, Map<String, bool> options,
      _Authorisation authorisation, int key) {
    if (authorisation.builtIn) options['uv'] = true;
    if (authorisation.parameter != null) {
      parameters[key] = authorisation.parameter;
      parameters[key + 1] = pinProtocol;
    }
    if (options.isNotEmpty) parameters[key == 8 ? 7 : 5] = options;
  }

  List<List<Uint8List>> _batches(AuthenticatorInfo info, List<Uint8List> ids) {
    final usable =
        ids.where((id) => id.isNotEmpty && id.length <= info.maxCredentialIdLength).toList();
    final size = max(1, min(info.maxCredentialCount, 8));
    return [
      for (var start = 0; start < usable.length; start += size)
        usable.sublist(start, min(start + size, usable.length))
    ];
  }

  List<Map<String, Object>> _list(List<Uint8List> ids) =>
      [for (final id in ids) {'type': 'public-key', 'id': id}];

  Future<Uint8List?> _find(String rpId, Uint8List hash, List<List<Uint8List>> groups,
      _Authorisation authorisation) async {
    for (final group in groups) {
      final parameters = <int, Object?>{1: rpId, 2: hash, 3: _list(group)};
      final options = <String, bool>{'up': false};
      _apply(parameters,
          options, _Authorisation(parameter: authorisation.parameter), 6);
      try {
        final reply = await client.command(0x02, parameters);
        final found = reply[1];
        return found is Map ? found['id'] as Uint8List : group.first;
      } on CtapException catch (error) {
        if (error.code != 0x2e) rethrow;
      }
    }
    return null;
  }

  Future<Map<String, Object?>> create(CreationRequest request, PasskeyContext context) async {
    try {
      return await _create(request, context);
    } on Object catch (error) {
      throw translate(error);
    }
  }

  Future<Map<String, Object?>> _create(CreationRequest request, PasskeyContext context) async {
    if (request.attachment == 'platform' && context.packageName == null) {
      throw const PasskeyException('NotSupportedError', 'A platform authenticator was requested');
    }
    final clientData = _clientData('webauthn.create', request.challenge, context);
    final hash = context.clientDataHash ?? sha256(clientData);
    final info = await client.info();
    final algorithms = request.algorithms.where(info.algorithms.contains).toList();
    if (algorithms.isEmpty) {
      throw const PasskeyException(
          'NotSupportedError', 'The key supports none of the requested algorithms');
    }
    final resident = request.residentKey == 'required' || request.residentKey == 'preferred';
    final extensions = request.extensions;
    final requested = <String, Object>{};
    final protection = _protectionPolicies[extensions['credentialProtectionPolicy']];
    if (protection != null) {
      if (extensions['enforceCredentialProtectionPolicy'] == true &&
          !info.extensions.contains('credProtect')) {
        throw const PasskeyException('NotAllowedError', 'The key cannot enforce credential protection');
      }
      requested['credProtect'] = protection;
    }
    if (extensions.containsKey('prf') || extensions['hmacCreateSecret'] == true) {
      requested['hmac-secret'] = true;
    }

    final groups = _batches(info, request.exclude);
    final permissions = permissionRegister | (groups.length > 1 ? permissionAssert : 0);
    final required = request.userVerification == 'required';
    final needed = request.userVerification != 'discouraged' || info.clientPin;
    final reply = await _verified(
        info, needed, permissions, context.rpId, hash, required, (authorisation) async {
      var exclude = groups.isEmpty ? null : groups.first;
      if (groups.length > 1) {
        final found = await _find(context.rpId, hash, groups, authorisation);
        exclude = found == null ? null : [found];
      }
      final parameters = <int, Object?>{
        1: hash,
        2: {'id': context.rpId, 'name': request.rpName.isEmpty ? context.rpId : request.rpName},
        3: {'id': request.userId, 'name': request.userName, 'displayName': request.displayName},
        4: [for (final algorithm in algorithms) {'alg': algorithm, 'type': 'public-key'}],
        if (exclude != null) 5: _list(exclude),
        if (requested.isNotEmpty) 6: requested,
      };
      _apply(parameters, {if (resident) 'rk': true}, authorisation, 8);
      if (!pinOnly) ui.notice('Confirm on the key');
      return client.command(0x01, parameters);
    });

    final data = reply[2];
    if (data is! Uint8List) throw const FormatException('The key returned no credential');
    final parsed = AuthenticatorData(data);
    final id = parsed.credentialId;
    final publicKey = parsed.publicKey;
    if (id == null || publicKey == null) throw const FormatException('The key returned no credential');
    final algorithm = publicKey[3] as int;
    final results = <String, Object>{};
    if (extensions['credProps'] == true) {
      results['credProps'] = {'rk': resident || _alwaysResident.contains(algorithm)};
    }
    if (extensions.containsKey('prf')) {
      results['prf'] = {'enabled': parsed.extensions['hmac-secret'] == true};
    }
    if (extensions['hmacCreateSecret'] == true) {
      results['hmacCreateSecret'] = parsed.extensions['hmac-secret'] == true;
    }
    final keep = request.attestation != 'none';
    final attestation = cborEncode(<String, Object?>{
      'fmt': keep ? reply[1] : 'none',
      'attStmt': keep ? reply[3] : <String, Object>{},
      'authData': data,
    });
    final spki = subjectPublicKeyInfo(publicKey);
    return {
      'id': toBase64Url(id),
      'rawId': toBase64Url(id),
      'type': 'public-key',
      'authenticatorAttachment': 'cross-platform',
      'response': {
        'clientDataJSON': toBase64Url(clientData),
        'attestationObject': toBase64Url(attestation),
        'authenticatorData': toBase64Url(data),
        'publicKey': ?(spki == null ? null : toBase64Url(spki)),
        'publicKeyAlgorithm': algorithm,
        'transports': [...info.transports]..sort(),
      },
      'clientExtensionResults': results,
    };
  }

  List<Uint8List>? _salts(Object? prf, Uint8List? credential) {
    if (prf is! Map) return null;
    Object? evaluation = prf['eval'];
    final perCredential = prf['evalByCredential'];
    if (credential != null && perCredential is Map) {
      evaluation = perCredential[toBase64Url(credential)] ?? evaluation;
    }
    if (evaluation is! Map || evaluation['first'] == null) return null;
    final prefix = joinBytes([utf8.encode('WebAuthn PRF'), [0]]);
    return [
      for (final name in ['first', 'second'])
        if (evaluation[name] != null)
          sha256(joinBytes([prefix, fromBase64Url(evaluation[name], 'prf input')]))
    ];
  }

  Future<Map<String, Object?>> get(AssertionRequest request, PasskeyContext context) async {
    try {
      return await _get(request, context);
    } on Object catch (error) {
      throw translate(error);
    }
  }

  Future<Map<String, Object?>> _get(AssertionRequest request, PasskeyContext context) async {
    final clientData = _clientData('webauthn.get', request.challenge, context);
    final hash = context.clientDataHash ?? sha256(clientData);
    final info = await client.info();
    final groups = _batches(info, request.allow);
    if (request.allow.isNotEmpty && groups.isEmpty) {
      throw const PasskeyException('NotAllowedError', 'The key holds no passkey for this site');
    }
    final prf = request.extensions['prf'];
    final wantsPrf = prf is Map && (prf['eval'] != null || prf['evalByCredential'] != null);
    final required = wantsPrf || request.userVerification == 'required';
    final needed = wantsPrf || request.userVerification != 'discouraged';
    Uint8List? chosen;
    List<Uint8List>? salts;
    HmacSecretInput? secret;
    final reply = await _verified(
        info, needed, permissionAssert, context.rpId, hash, required, (authorisation) async {
      final perCredential = prf is Map && prf['evalByCredential'] != null;
      final single = groups.length == 1 && groups.first.length == 1;
      chosen = single ? groups.first.first : null;
      if (groups.length > 1 || (groups.length == 1 && !single && perCredential)) {
        final search = perCredential
            ? [for (final group in groups) for (final id in group) [id]]
            : groups;
        chosen = await _find(context.rpId, hash, search, authorisation);
        if (chosen == null) {
          throw const PasskeyException('NotAllowedError', 'The key holds no passkey for this site');
        }
      }
      final allow = chosen != null ? [chosen!] : (groups.isEmpty ? null : groups.first);
      salts = _salts(prf, chosen);
      final parameters = <int, Object?>{1: context.rpId, 2: hash, if (allow != null) 3: _list(allow)};
      if (salts != null) {
        secret = await client.hmacSecretInput(salts!);
        parameters[4] = {'hmac-secret': secret!.input};
      }
      _apply(parameters, <String, bool>{}, authorisation, 6);
      if (!pinOnly) ui.notice('Confirm on the key');
      return client.command(0x02, parameters);
    });

    final total = reply[5] is int ? min(reply[5] as int, 64) : 1;
    final replies = [reply];
    for (var index = 1; index < total; index++) {
      replies.add(await client.command(0x08));
    }
    var selected = reply;
    if (replies.length > 1) {
      final accounts = replies.map((entry) {
        final user = entry[4];
        String text(String name) => user is Map && user[name] is String ? user[name] as String : '';
        return PasskeyAccount(text('name'), text('displayName'));
      }).toList();
      final index = await ui.chooseAccount(accounts);
      if (index == null || index < 0 || index >= replies.length) {
        throw const PasskeyException('NotAllowedError', 'No account was chosen');
      }
      selected = replies[index];
    }
    final data = selected[2];
    final signature = selected[3];
    final descriptor = selected[1];
    final id = descriptor is Map ? descriptor['id'] as Uint8List : chosen;
    if (data is! Uint8List || signature is! Uint8List || id == null) {
      throw const FormatException('The key returned an incomplete assertion');
    }
    final results = <String, Object>{};
    if (request.extensions.containsKey('prf')) {
      final output = AuthenticatorData(data).extensions['hmac-secret'];
      if (salts != null && output is Uint8List) {
        final values = secret!.decrypt(output);
        results['prf'] = {
          'results': {
            'first': toBase64Url(values.sublist(0, 32)),
            if (salts!.length > 1) 'second': toBase64Url(values.sublist(32, 64)),
          }
        };
      } else {
        results['prf'] = <String, Object>{};
      }
    }
    final user = selected[4];
    final handle = user is Map && user['id'] is Uint8List ? user['id'] as Uint8List : null;
    return {
      'id': toBase64Url(id),
      'rawId': toBase64Url(id),
      'type': 'public-key',
      'authenticatorAttachment': 'cross-platform',
      'response': {
        'clientDataJSON': toBase64Url(clientData),
        'authenticatorData': toBase64Url(data),
        'signature': toBase64Url(signature),
        'userHandle': ?(handle == null || handle.isEmpty ? null : toBase64Url(handle)),
      },
      'clientExtensionResults': results,
    };
  }
}
