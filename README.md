# omemo_dart

`omemo_dart` implements OMEMO 0.3.0 as spoken by Conversations
(`eu.siacs.conversations.axolotl`) for Dart/Flutter XMPP clients. It is
XMPP-agnostic: callers map intermediary key/payload types to stanza XML.
Everything is exported from `package:omemo_dart/omemo_dart.dart`.

The classic XEP-0384 **0.8.3** stack has been removed from this fork.

## Layout

| Path | Contents |
|------|----------|
| `lib/src/constants.dart`, `crypto.dart` | AES-128-GCM payload with the auth tag moved onto the key |
| `lib/src/errors.dart`, `helpers.dart` | `OmemoError` family, random bytes / 31-bit OMEMO ids |
| `lib/src/omemo/` | `AxolotlOmemoManager`, device + snapshot, bundle, stanza, results, `canSendAllDevicesReached` |

### Manager boundary

- construct with a local device + `fetchDeviceList` / `fetchBundle` callbacks
- `onOutgoingStanza` → encryption result (`encryptedKeys`, payload, `canSend`)
- `onIncomingStanza` → decryption result

## Important Notes

- **This library has not been audited. Use at your own risk.**
- Axolotl targets Conversations wire compatibility.

## License

See the repository root.
