-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(X)->timer:apply_after(1,crypto,hash,[md5,X]).
