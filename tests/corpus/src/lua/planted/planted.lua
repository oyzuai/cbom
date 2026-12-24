-- Uses each algorithm once. Its comments name others: ngx.md5("a"), rc4
local aes = require "resty.aes"
local cipher = require("openssl.cipher")
local digest = require "openssl.digest"
local hmac = require "openssl.hmac"
local pkey = require "openssl.pkey"
local jwt = require("resty.jwt")
local ssl = require("ssl")

local _M = { _VERSION = "1.0.0" }
local kinds = { strong = "sha512", usual = "sha256" }

function _M.digests(text)
  return ngx.md5(text), ngx.sha1_bin(text), digest.new("sha256"):final(text),
    hmac.new("key", kinds.strong):final(text)
end

function _M.ciphers(key)
  local name = "aes-" .. "256" .. "-gcm"
  local legacy = aes:new(key, nil, aes.cipher(128, "cbc"))
  return cipher.new(name), legacy
end

function _M.signatures()
  return pkey.new({ type = "RSA", bits = 2048 }), pkey.new{ type = "EC", curve = "secp384r1" }
end

function _M:token(key, claims)
  return jwt:sign(key, { header = { typ = "JWT", alg = "HS384" }, payload = claims })
end

function _M.password(text)
  local bcrypt = require "bcrypt"
  return bcrypt.digest(text, 12)
end

function _M.wrap(socket)
  return ssl.wrap(socket, { mode = "client", protocol = "tlsv1_2" })
end

-- What is chosen elsewhere is not known.
function _M.chosen(name)
  return digest.new(name)
end

return _M
