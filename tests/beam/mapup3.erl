-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(M)->#{f=>fun crypto:hash/2,g=>M}.
