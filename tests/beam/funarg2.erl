-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(G)->G({x,fun crypto:hash/2}).
