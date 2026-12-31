import 'dart:convert';
import 'dart:typed_data';

import 'package:planted/planted.dart';

String digest(String text) => '${md5.convert(utf8.encode(text))}';

Future<void> main(List<String> arguments) async {
  final vault = Vault();
  print(vault.seal(Uint8List(16), Uint8List(arguments.length)));
  print(vault.old(Uint8List(arguments.length)));
  print(digest(arguments.join()));
  await vault.agree();
  if (arguments.isNotEmpty) await vault.connect(arguments.first);
}
