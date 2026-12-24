require 'openssl'
require_relative '../lib/shop/auth'

cipher = OpenSSL::Cipher.new('aes-128-ctr') # ships: not-found
raise unless Shop::Auth.new.sign('text', cipher.random_key)
