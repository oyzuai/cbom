# Shows that what was planted works, without the gems that it uses.
require_relative 'planted/planted'
require_relative 'clean/clean'
planted = Example::Planted.new
planted.ciphers('text', 'k' * 32, 'i' * 12)
planted.digests('text')
planted.signatures('text')
planted.exchange
planted.passwords('password')
planted.fetch
planted.chosen('SHA256', 'text')
puts Clean.texts('a').inspect
