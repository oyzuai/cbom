-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(F,X)->rpc:call(node(),crypto,F,[md5,X]).
