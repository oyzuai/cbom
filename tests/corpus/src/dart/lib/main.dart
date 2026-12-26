// Dart as a Flutter app has it. Only what is called stays in the program.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/dart.dart';
import 'package:pointycastle/api.dart' show AEADParameters, KeyParameter;
import 'package:pointycastle/block/aes.dart';
import 'package:pointycastle/block/modes/gcm.dart';
import 'package:pointycastle/digests/ripemd160.dart';

class Vault {
  Uint8List seal(Uint8List key, Uint8List text) {
    final cipher = GCMBlockCipher(AESEngine())
      ..init(true, AEADParameters(KeyParameter(key), 128, Uint8List(12), Uint8List(0)));
    return cipher.process(text);
  }

  Uint8List old(Uint8List text) => RIPEMD160Digest().process(text);

  crypto.Digest digest(String text) => crypto.md5.convert(utf8.encode(text));

  Future<void> agree() async => print(await (await DartX25519().newKeyPair()).extractPublicKey());

  Future<void> connect(String host) async => (await SecureSocket.connect(host, 443)).destroy();
}

Future<void> main(List<String> arguments) async {
  final vault = Vault();
  print(vault.seal(Uint8List(16), Uint8List(arguments.length)));
  print(vault.old(Uint8List(arguments.length)));
  print(vault.digest(arguments.join()));
  await vault.agree();
  if (arguments.isNotEmpty) await vault.connect(arguments.first);
}
