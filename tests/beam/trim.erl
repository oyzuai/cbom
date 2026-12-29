-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(X)->F=erlang:make_fun(crypto,hash,2),g(1),g(X),g(2),F(md5,X).
g(X)->put(a,X).
