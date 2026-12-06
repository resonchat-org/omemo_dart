import 'dart:convert';

import 'package:logging/logging.dart';
import 'package:omemo_dart/omemo_dart.dart';

Future<void> main() async {
  Logger.root.level = Level.ALL;
  Logger.root.onRecord.listen((r) => print(r));

  const aliceJid = 'alice@example.org';
  const bobJid = 'bob@example.org';
  final aliceDev = await AxolotlDevice.generateNewDevice(aliceJid);
  final bobDev = await AxolotlDevice.generateNewDevice(bobJid);
  final aliceId = await aliceDev.deviceId;
  final bobId = await bobDev.deviceId;
  final bobBundle = await bobDev.toBundle();

  final alice = AxolotlOmemoManager(
    aliceDev,
    fetchDeviceList: (jid) async => jid == bobJid ? [bobId] : null,
    fetchBundle: (jid, id) async =>
        jid == bobJid && id == bobId ? bobBundle : null,
  );
  final bob = AxolotlOmemoManager(
    bobDev,
    fetchDeviceList: (_) async => null,
    fetchBundle: (_, __) async => null,
  )..trackPreKeyIds(bobDev.store.preKeyStore.store.keys);

  final enc = await alice.onOutgoingStanza(
    AxolotlOutgoingStanza(
      recipientJids: [bobJid],
      payload: utf8.encode('Hello from OMEMO'),
    ),
  );
  print('canSend=${enc.canSend} keys=${enc.encryptedKeys}');

  final key = enc.encryptedKeys[bobJid]!.single;
  final dec = await bob.onIncomingStanza(
    AxolotlIncomingStanza(
      bareSenderJid: aliceJid,
      senderDeviceId: aliceId,
      keys: [AxolotlEncryptedKey(bobId, key.value, key.prekey)],
      iv: enc.iv,
      payload: enc.ciphertext,
    ),
  );
  print('decrypted: ${dec.payload}');
}
