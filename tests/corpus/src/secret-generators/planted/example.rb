def issue_ticket
  candidate = ::Kernel.rand(100000..999999)
  reset_token = candidate
  reset_token
end

def generate_otp
  return ::Random.rand(100000..999999)
end
