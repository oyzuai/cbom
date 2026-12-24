-- ngx.md5("a")
--[==[ local md5 = require "md5"
md5.sumhexa("a") ]] ]==]
local help = [[Call ngx.sha1_bin("a") or require "resty.aes"]]
local plain = 'ngx.md5("a")'

-- A table of its own by the name of a library.
local md5 = {}
function md5.sum(text)
  return text:reverse()
end

return { help = help, plain = plain, text = md5.sum("a"), half = #plain / 2, goto_ = 1 }
