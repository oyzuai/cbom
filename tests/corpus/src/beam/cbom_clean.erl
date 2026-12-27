-module(cbom_clean).
-export([value/0]).

value() -> {crypto, hash, sha256, verify_none}.
