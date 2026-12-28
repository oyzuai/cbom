require 'securerandom'

def play
  key = ::Kernel.rand(0..5)
  table = {key => 'item'}
  game_roll = ::Random.rand(1..6)
  colour_code = ::Random.rand(0..255)
  reset_token = SecureRandom.hex(16)
  table
end
