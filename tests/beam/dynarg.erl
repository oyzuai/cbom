-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(M)->M:go(fun crypto:hash/2).
