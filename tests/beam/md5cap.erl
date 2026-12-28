-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(X)->lists:map(fun erlang:md5/1,X).
