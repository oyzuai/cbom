-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(X)->rpc:call(node(),crypto,hash,[md5,X]).
