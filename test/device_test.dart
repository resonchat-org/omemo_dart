import 'dart:convert';
import 'dart:typed_data';

import 'package:libsignal_protocol_dart/libsignal_protocol_dart.dart';
import 'package:omemo_dart/omemo_dart.dart';
import 'package:test/test.dart';

void main() {
  test('fingerprint is 66 hex chars (33-byte identity)', () async {
    final device = await AxolotlDevice.generateNewDevice(
      'x@y.z',
      preKeyCount: 1,
    );
    final fp = await device.fingerprint;
    expect(fp.length, 66);
    expect(RegExp(r'^[0-9a-f]+$').hasMatch(fp), isTrue);
  });

  test('replenishPreKeys tops up instead of appending every time', () async {
    final device = await AxolotlDevice.generateNewDevice(
      'a@b.c',
      preKeyCount: 2,
    );
    expect(device.store.preKeyStore.store.length, 2);

    final added = await device.replenishPreKeys(5);
    expect(added, hasLength(3));
    expect(device.store.preKeyStore.store.length, 5);

    final second = await device.replenishPreKeys(5);
    expect(second, isEmpty);
    expect(device.store.preKeyStore.store.length, 5);
  });

  test('device snapshot roundtrip preserves identity', () async {
    final device = await AxolotlDevice.generateNewDevice(
      'a@b.c',
      preKeyCount: 3,
    );
    final ids = device.store.preKeyStore.store.keys.toList();
    final snap = await device.snapshot(ids);
    final restored = await AxolotlDevice.fromSnapshot(snap);
    expect(await restored.deviceId, await device.deviceId);
    expect(await restored.fingerprint, await device.fingerprint);
  });

  test('device snapshot roundtrip keeps session records', () async {
    final device = await AxolotlDevice.generateNewDevice(
      'a@b.c',
      preKeyCount: 1,
    );
    const peer = 'peer@b.c';
    final record = Uint8List.fromList([9, 8, 7, 6]);
    device.store.sessionStore.sessions[const SignalProtocolAddress(peer, 7)] =
        record;
    final snap = await device.snapshot(
      device.store.preKeyStore.store.keys.toList(),
    );
    final restored = await AxolotlDevice.fromSnapshot(
      AxolotlDeviceSnapshot.fromJson(snap.toJson()),
    );
    expect(
      restored.store.sessionStore.sessions[const SignalProtocolAddress(
        peer,
        7,
      )],
      record,
    );
    expect(
      AxolotlDeviceSnapshot.fromJson(
        jsonDecode(jsonEncode(snap.toJson())) as Map<String, dynamic>,
      ).sessions.single.deviceId,
      7,
    );
  });
}
