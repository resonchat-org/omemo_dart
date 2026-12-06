import 'dart:math';

/// Use Dart's cryptographically secure random number generator at Random.secure()
/// to generate [length] random numbers between 0 and 256 exclusive.
List<int> generateRandomBytes(int length) {
  final bytes = List<int>.empty(growable: true);
  final r = Random.secure();
  for (var i = 0; i < length; i++) {
    bytes.add(r.nextInt(256));
  }

  return bytes;
}

/// Generate a random OMEMO identifier in `[1, 2**31 - 1]` (never 0).
///
/// **31 bits, not 32, and the distinction is the whole point of this
/// function.** Every caller uses it for an identifier that travels on the wire
/// and is parsed by the peer as a *signed* Java `int`:
///
///  * device ids in `<list><device id='…'/></list>` / `<devices><device id='…'/>`
///  * `signedPreKeyId` and `preKeyId` in the bundle
///
/// Conversations reads a prekey id with `Integer.valueOf(attribute)`. A value
/// at or above 2**31 is not out of range for a Dart `int` — it parses fine on
/// our side and prints fine in our logs — so it looks correct everywhere we
/// can see, and on the peer it throws `NumberFormatException` and the prekey
/// is silently dropped. When enough ids land above 2**31 the prekey list comes
/// back empty, the peer declares the device broken, and it can neither encrypt
/// to us nor tell us why.
///
/// Signal generates these with `Math.abs(SecureRandom.getNextInt(
/// Integer.MAX_VALUE))`, i.e. the signed-positive range. This used to return
/// the full unsigned 32-bit range, which is how a client can be
/// self-consistent and still be unreadable by every real one.
///
/// XEP-0384 0.9.1 clarifies that identifiers are in `1 … 2³¹−1` (examples no
/// longer use `id='0'`). Returning 0 is therefore forbidden.
int generateRandomOmemoId() {
  // nextInt(max) → [0, max). Skip 0 explicitly for the 0.9.1 id rule.
  var id = 0;
  while (id == 0) {
    id = Random.secure().nextInt(0x7FFFFFFF);
  }
  return id;
}
