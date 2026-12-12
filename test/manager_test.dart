import 'dart:convert';

import 'package:omemo_dart/omemo_dart.dart';
import 'package:test/test.dart';

void main() {
  group('encryption targets', () {
    const peer = 'bob@example.org';
    const outgoing = AxolotlOutgoingStanza(recipientJids: [peer], payload: [1]);
    late AxolotlDevice device;
    late AxolotlDevice bob;
    late int id;

    setUp(() async {
      device = await AxolotlDevice.generateNewDevice('a@b.c', preKeyCount: 1);
      bob = await AxolotlDevice.generateNewDevice(peer, preKeyCount: 1);
      id = await bob.deviceId;
    });

    test(
      'an unfiltered device push cannot replace a failed trust lookup',
      () async {
        final manager = AxolotlOmemoManager(
          device,
          fetchDeviceList: (_) async => null,
          fetchBundle: (_, _) => bob.toBundle(),
        );
        await manager.onDeviceListUpdate(peer, [id]);
        expect(await manager.getDevicesFor(peer), [id]);
        final result = await manager.onOutgoingStanza(outgoing);
        expect(result.canSend, isFalse);
        expect(result.encryptedKeys, isEmpty);
        expect(device.store.sessionStore.sessions, isEmpty);
      },
    );

    test(
      'one failed list lookup costs one request and no snapshot write',
      () async {
        var reads = 0;
        var writes = 0;
        final manager = AxolotlOmemoManager(
          device,
          fetchDeviceList: (_) async {
            reads++;
            return null;
          },
          fetchBundle: (_, _) async => null,
          commitDevice: (_) async {
            writes++;
          },
        );
        expect((await manager.onOutgoingStanza(outgoing)).canSend, isFalse);
        expect(reads, 1);
        expect(writes, 0);
      },
    );

    test('duplicate JIDs and device ids advance a session only once', () async {
      var reads = 0;
      final manager = AxolotlOmemoManager(
        device,
        fetchDeviceList: (_) async {
          reads++;
          return [id, id];
        },
        fetchBundle: (_, _) => bob.toBundle(),
      );
      final result = await manager.onOutgoingStanza(
        const AxolotlOutgoingStanza(recipientJids: [peer, peer], payload: [1]),
      );
      expect(result.canSend, isTrue);
      expect(result.encryptedKeys[peer], hasLength(1));
      expect(reads, 1);
    });
  });

  test(
    'concurrent top-ups publish one pool and persist only new keys',
    () async {
      final device = await AxolotlDevice.generateNewDevice(
        'a@b.c',
        preKeyCount: 1,
      );
      var commits = 0;
      final manager = AxolotlOmemoManager(
        device,
        fetchDeviceList: (_) async => null,
        fetchBundle: (_, _) async => null,
        commitDevice: (_) async {
          commits++;
        },
      )..trackPreKeyIds(device.store.preKeyStore.store.keys);
      await Future.wait([
        manager.replenishPreKeys(5),
        manager.replenishPreKeys(5),
      ]);
      expect((await manager.getLocalBundle()).preKeysEncoded, hasLength(5));
      expect(commits, 1);
    },
  );

  group('incoming Signal keys', () {
    const sender = 'a@example.org';
    const peer = 'b@example.org';
    late AxolotlOmemoManager alice;
    late AxolotlOmemoManager bob;
    late int recipientId;
    late int writes;

    setUp(() async {
      final device = await AxolotlDevice.generateNewDevice(
        peer,
        preKeyCount: 2,
      );
      recipientId = await device.deviceId;
      writes = 0;
      alice = AxolotlOmemoManager(
        await AxolotlDevice.generateNewDevice(sender, preKeyCount: 1),
        fetchDeviceList: (_) async => [recipientId],
        fetchBundle: (_, _) => device.toBundle(),
      );
      bob = AxolotlOmemoManager(
        device,
        fetchDeviceList: (_) async => [await alice.getDeviceId()],
        fetchBundle: (_, _) async => null,
        commitDevice: (_) async {
          writes++;
        },
      )..trackPreKeyIds(device.store.preKeyStore.store.keys);
    });

    Future<AxolotlIncomingStanza> send(String? text) async {
      final result = await alice.onOutgoingStanza(
        AxolotlOutgoingStanza(
          recipientJids: [peer],
          payload: text == null ? null : utf8.encode(text),
        ),
      );
      expect(result.canSend, isTrue);
      if (text != null) {
        expect(result.ciphertext, isNotNull);
        expect(result.iv, isNotNull);
      }
      return AxolotlIncomingStanza(
        bareSenderJid: sender,
        senderDeviceId: await alice.getDeviceId(),
        keys: result.encryptedKeys[peer]!,
        iv: result.iv,
        payload: result.ciphertext,
      );
    }

    test(
      'a restart preserves the ratchet and prekey consumption for a reply',
      () async {
        final packet = await send('first');
        expect(packet.keys.single.prekey, isTrue);
        final received = await bob.onIncomingStanza(packet);
        expect(received.payload, 'first');
        expect(received.usedPreKeyId, isNotNull);
        final device = await bob.getDevice();
        final saved = await device.snapshot(
          device.store.preKeyStore.store.keys.toList(),
        );
        await bob.setDevice(await AxolotlDevice.fromSnapshot(saved));
        expect((await bob.getLocalBundle()).preKeysEncoded, hasLength(1));

        final reply = await bob.onOutgoingStanza(
          AxolotlOutgoingStanza(
            recipientJids: [sender],
            payload: utf8.encode('reply'),
          ),
        );
        expect(reply.canSend, isTrue);
        expect(reply.encryptedKeys[sender]!.single.prekey, isFalse);
        final opened = await alice.onIncomingStanza(
          AxolotlIncomingStanza(
            bareSenderJid: peer,
            senderDeviceId: recipientId,
            keys: reply.encryptedKeys[sender]!,
            iv: reply.iv,
            payload: reply.ciphertext,
          ),
        );
        expect(opened.error, isNull);
        expect(opened.payload, 'reply');
      },
    );

    test('wrong recipient leaves the session and prekeys untouched', () async {
      final packet = await send('hello');
      final result = await bob.onIncomingStanza(
        AxolotlIncomingStanza(
          bareSenderJid: sender,
          senderDeviceId: packet.senderDeviceId,
          keys: [
            AxolotlEncryptedKey(
              recipientId + 1,
              packet.keys.single.value,
              true,
            ),
          ],
          iv: packet.iv,
          payload: packet.payload,
        ),
      );
      expect(result.error, isA<NotEncryptedForDeviceError>());
      expect(writes, 0);
      expect((await bob.getLocalBundle()).preKeysEncoded, hasLength(2));
      expect((await bob.onIncomingStanza(packet)).payload, 'hello');
    });

    test('a bad matching candidate does not hide a later valid key', () async {
      final packet = await send('你好 🌍');
      final result = await bob.onIncomingStanza(
        AxolotlIncomingStanza(
          bareSenderJid: sender,
          senderDeviceId: packet.senderDeviceId,
          keys: [AxolotlEncryptedKey(recipientId, '???', true), ...packet.keys],
          iv: packet.iv,
          payload: packet.payload,
        ),
      );
      expect(result.payload, '你好 🌍');
      expect(writes, 1);
    });

    test(
      'out-of-order messages decrypt once each and a replay is rejected',
      () async {
        final first = await send('first');
        final second = await send('second');
        expect((await bob.onIncomingStanza(second)).payload, 'second');
        expect((await bob.onIncomingStanza(first)).payload, 'first');
        final duplicate = await bob.onIncomingStanza(second);
        expect(duplicate.payload, isNull);
        expect(duplicate.error, isNotNull);
        expect(writes, 2);
      },
    );

    test('a key transport establishes a session without a body', () async {
      final result = await bob.onIncomingStanza(await send(null));
      expect(result.payload, isNull);
      expect(result.error, isNull);
      expect(result.newSessions[sender], [await alice.getDeviceId()]);
      expect((await bob.onIncomingStanza(await send('next'))).payload, 'next');
    });
  });

  test('published bundle caps historical prekeys', () async {
    final device = await AxolotlDevice.generateNewDevice(
      'a@b.c',
      preKeyCount: axolotlMaxPublishedPreKeyCount + 20,
    );
    final manager = AxolotlOmemoManager(
      device,
      fetchDeviceList: (_) async => null,
      fetchBundle: (_, _) async => null,
    )..trackPreKeyIds(device.store.preKeyStore.store.keys);

    final bundle = await manager.getLocalBundle();
    expect(bundle.preKeysEncoded, hasLength(axolotlMaxPublishedPreKeyCount));
  });
}
