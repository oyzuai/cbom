-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(X)->F=case g(X) of a->fun ?MODULE:h/2; b-> fun ?MODULE:g2/2; _->fun crypto:hash/2 end,F(sha,X).
g(X)->X.
h(A,_)->A.
g2(A,_)->A.
