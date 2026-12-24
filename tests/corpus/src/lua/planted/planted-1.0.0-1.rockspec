package = "planted"
version = "1.0.0-1"
source = { url = "https://example.com/planted-1.0.0.tar.gz", md5 = "d41d8cd98f00b204e9800998ecf8427e" }
description = { summary = "Uses encryption on purpose" }
dependencies = { "lua >= 5.1", "lua-resty-openssl" }
build = { type = "builtin", modules = { planted = "planted.lua" } }
