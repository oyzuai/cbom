-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(X)->erlang:md5(X).
