-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(G)->G(fun crypto:hash/2).
