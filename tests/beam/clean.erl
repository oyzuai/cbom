-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(X)->lists:map(fun lists:reverse/1,X).
