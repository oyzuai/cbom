-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(X)->timer:tc(crypto,hash,[md5,X]).
