import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/dart.dart';
import 'package:pointycastle/export.dart' as pc;

import 'names.dart';

/// Keeps things safe.
class Vault {
  Uint8List seal(Uint8List key, Uint8List text) {
    final cipher = pc.GCMBlockCipher(pc.AESEngine())
      ..init(true, pc.AEADParameters(pc.KeyParameter(key), 128, Uint8List(12), Uint8List(0)));
    return cipher.process(text);
  }

  Uint8List old(Uint8List text) => pc.Digest(oldDigest).process(text);

  Future<void> agree() async {
    final pair = await DartX25519().newKeyPair();
    print(await pair.extractPublicKey());
  }

  Future<void> connect(String host) async {
    final socket = await SecureSocket.connect(host, 443);
    socket.destroy();
  }

  /// Nothing calls this one, so Dart leaves it out.
  Uint8List older(Uint8List text) => pc.MD4Digest().process(text);
}
