-module(cbom_planted).
-export([digest/1, connect/1]).

digest(Data) -> crypto:hash(sha256, Data).

connect(Socket) ->
    ssl:connect(Socket, [{verify, verify_none}, {versions, ['tlsv1.3']},
                         {ciphers, ["TLS_AES_128_GCM_SHA256"]}]).
