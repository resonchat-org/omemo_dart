import 'dart:convert';

import 'package:cryptography/cryptography.dart';
import 'package:omemo_dart/omemo_dart.dart';
import 'package:test/test.dart';

void main() {
  test('AES-128-GCM auth-tag-in-key roundtrip', () async {
    final plain = utf8.encode('hello axolotl');
    final enc = await axolotlEncryptPayload(plain);

    expect(enc.iv.length, axolotlIvLength);
    expect(enc.keyPlusTag.length, axolotlAesKeyLength + axolotlGcmTagLength);

    final dec = await axolotlDecryptPayload(
      ciphertextWithoutTag: enc.ciphertextWithoutTag,
      keyPlusTag: enc.keyPlusTag,
      iv: enc.iv,
    );
    expect(utf8.decode(dec), 'hello axolotl');
  });

  for (final field in ['ciphertext', 'tag', 'iv']) {
    test('rejects a modified $field', () async {
      final enc = await axolotlEncryptPayload(utf8.encode('你好 🌍'));
      final body = [...enc.ciphertextWithoutTag];
      final key = [...enc.keyPlusTag];
      final iv = [...enc.iv];
      final bytes = switch (field) {
        'tag' => key,
        'iv' => iv,
        _ => body,
      };
      bytes[bytes.length - 1] ^= 1;
      await expectLater(
        axolotlDecryptPayload(
          ciphertextWithoutTag: body,
          keyPlusTag: key,
          iv: iv,
        ),
        throwsA(isA<SecretBoxAuthenticationError>()),
      );
    });
  }

  test('rejects short key material in auth-tag-in-key mode', () async {
    final enc = await axolotlEncryptPayload(utf8.encode('x'));
    expect(
      () => axolotlDecryptPayload(
        ciphertextWithoutTag: enc.ciphertextWithoutTag,
        keyPlusTag: enc.keyPlusTag.sublist(0, 16),
        iv: enc.iv,
      ),
      throwsArgumentError,
    );
  });
}
