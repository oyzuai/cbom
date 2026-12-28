-module(old).
-export([a/1,b/2,c/1,d/0,e/1,f/2,g/1]).
a(X) -> crypto:hmac(sha, <<"k">>, X).
b(K,X) -> crypto:block_encrypt(aes_cbc128, K, <<0:128>>, X).
c(X) -> crypto:md5(X).
d() -> httpc:request("https://example.org").
e(K) -> crypto:stream_init(rc4, K).
f(K,V) -> crypto:exor(K,V).
g(X) -> S = crypto:hash_init(md5), crypto:hash_final(crypto:hash_update(S, X)).
