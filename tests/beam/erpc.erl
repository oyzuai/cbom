-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(X)->erpc:call(node(),crypto,hash,[md5,X]).
