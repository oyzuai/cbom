-module(cur).
-export([a/1,b/3,c/1,d/2,e/1,f/1,g/1,h/1,i/2]).
a(X) -> crypto:hash(md5, X).
b(K,I,X) -> crypto:crypto_one_time_aead(aes_256_gcm, K, I, X, <<>>, true).
c(H) -> ssl:connect(H, 443, [{verify, verify_none}, {versions, ['tlsv1.2']}]).
d(K,X) -> crypto:mac(hmac, sha256, K, X).
e(X) -> lists:map(fun crypto:md5/1, X), lists:map(fun(Y) -> crypto:hash(sha, Y) end, X).
f(X) -> T = case X of 1 -> sha256; _ -> sha512 end, crypto:hash(T, X).
g(X) -> H = sha384, io:format("~p", [X]), Y = X ++ "a", crypto:hash(H, Y).
h(H) -> Opts = [{verify, verify_none}, {server_name_indication, H}], ssl:connect(H, 443, Opts).
i(F, X) -> F(X).
