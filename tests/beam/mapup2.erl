-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(M)->M#{f=>{x,[fun crypto:hash/2]}}.
