-module(plain).
-export([a/2,b/2]).
a(F, L) -> lists:map(F, L), [F(X) || X <- L].
b(M, X) -> M:handle_call(X).
