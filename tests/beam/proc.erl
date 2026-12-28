-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(X)->proc_lib:spawn_link(crypto,hash,[md5,X]).
