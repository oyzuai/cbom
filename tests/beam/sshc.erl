-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(H)->ssh:connect(H,22,[]).
