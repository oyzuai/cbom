-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(L)->ssl:handshake_continue(L,[{verify,verify_none}]).
