-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(X)->{F}=case X of a->{fun lists:map/2}; _->{fun crypto:hash/2} end,F(sha,g(X)).
g(X)->X.
